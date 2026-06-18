#!/usr/bin/env python3
"""
Tests du bot IA SOC — pipeline de triage et protection anti-flood / DDoS.

Exécution :  python3 -m unittest discover -s k8s/tests -v
             (ou)  python3 k8s/tests/test_ai_soc_bot.py

Aucune dépendance externe (stdlib unittest). Ollama et TheHive sont mockés :
on ne teste PAS le LLM, on teste la LOGIQUE de décision du bot (dédup, flood,
budget LLM, disjoncteur, floor de sévérité, fallback, N2 templated, IOCs).
"""
import importlib.util
import io
import os
import sys
import time
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
BOT_PATH = os.path.normpath(os.path.join(HERE, "..", "ai-soc-bot.py"))

spec = importlib.util.spec_from_file_location("ai_soc_bot", BOT_PATH)
bot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bot)


class StopLoop(Exception):
    """Sentinelle pour sortir de la boucle infinie main() après un cycle."""


def make_alert(aid, title="Suricata: Alert STREAM invalid ack", src_ip="203.0.113.7",
               severity=2, desc=None):
    if desc is None:
        desc = f"**Source IP:** {src_ip}\nSignature réseau détectée."
    return {"_id": aid, "title": title, "severity": severity, "description": desc}


VALID_N1 = {
    "verdict": "VRAI_POSITIF", "urgence": "MOYENNE", "type_attaque": "Scan_reseau",
    "mitre_technique": "T1046", "justification": "scan TCP furtif détecté.",
}


def run_one_cycle(alerts, ollama_fn):
    """Pilote le vrai main() sur UN seul cycle (un batch d'alertes).

    Retourne la liste des appels update_alert : [(aid, mode), ...] et le nombre
    d'appels LLM. sleep() est patché pour interrompre la boucle après un cycle.
    """
    patches = {}
    update_calls = []
    llm_calls = {"n": 0}

    def fake_get_alerts():
        return alerts

    def fake_update_alert(aid, old_desc, n1, n2, obs, mode="llm"):
        update_calls.append((aid, mode))

    def counting_ollama(prompt, max_retries=2):
        llm_calls["n"] += 1
        return ollama_fn()

    def stop_sleep(*_):
        raise StopLoop()

    for name, fn in (("get_alerts", fake_get_alerts),
                     ("update_alert", fake_update_alert),
                     ("call_ollama_json", counting_ollama)):
        patches[name] = getattr(bot, name)
        setattr(bot, name, fn)
    orig_sleep = bot.time.sleep
    bot.time.sleep = stop_sleep
    try:
        with redirect_stdout(io.StringIO()):
            try:
                bot.main()
            except StopLoop:
                pass
    finally:
        for name, fn in patches.items():
            setattr(bot, name, fn)
        bot.time.sleep = orig_sleep
    return update_calls, llm_calls["n"]


class BotTestBase(unittest.TestCase):
    def setUp(self):
        # Réinitialise tout l'état global du module entre les tests
        bot.processed_alerts.clear()
        bot.dedup_cache.clear()
        bot.arrival_times.clear()
        bot.sig_counter.clear()
        bot._cb.update({"fails": 0, "open_until": 0.0})
        # Valeurs par défaut connues (au cas où un test précédent les modifie)
        bot.FLOOD_WINDOW_SEC = 60
        bot.FLOOD_THRESHOLD = 30
        bot.MAX_LLM_PER_CYCLE = 5
        bot.SIG_FLOOD_THRESHOLD = 15
        bot.CB_FAIL_THRESHOLD = 3
        bot.CB_COOLDOWN_SEC = 120


# ---------------------------------------------------------------------------
# 1. Briques unitaires
# ---------------------------------------------------------------------------
class UnitTests(BotTestBase):
    def test_signature_ip_agnostic(self):
        a = bot.normalize_signature("Alert from 10.0.0.5 port 443")
        b = bot.normalize_signature("Alert from 203.0.113.9 port 22")
        self.assertEqual(a, b)

    def test_extract_iocs_filters_private(self):
        txt = "src 203.0.113.7 to 10.244.1.2 and 127.0.0.1 hash d41d8cd98f00b204e9800998ecf8427e"
        iocs = bot.extract_iocs(txt)
        self.assertIn("203.0.113.7", iocs["ips"])
        self.assertNotIn("10.244.1.2", iocs["ips"])
        self.assertNotIn("127.0.0.1", iocs["ips"])
        self.assertIn("d41d8cd98f00b204e9800998ecf8427e", iocs["hashes"])

    def test_validate_n1(self):
        self.assertTrue(bot.validate_n1(VALID_N1))
        self.assertFalse(bot.validate_n1({"verdict": "MAYBE"}))
        self.assertFalse(bot.validate_n1(None))

    def test_severity_floor_raises_urgency(self):
        n1 = dict(VALID_N1, urgence="BASSE")
        out = bot.apply_severity_floor(n1, 12, None)  # level 12 → CRITIQUE
        self.assertEqual(out["urgence"], "CRITIQUE")
        self.assertTrue(out.get("floor_appliqué"))

    def test_severity_floor_kb_minimum(self):
        kb = {"urgence_min": "HAUTE"}
        n1 = dict(VALID_N1, urgence="BASSE")
        out = bot.apply_severity_floor(n1, 1, kb)
        self.assertEqual(out["urgence"], "HAUTE")

    def test_fallback_n1_shape(self):
        fb = bot.fallback_n1(8, None)
        self.assertTrue(bot.validate_n1(fb))
        self.assertTrue(fb.get("fallback"))
        self.assertEqual(fb["verdict"], "VRAI_POSITIF")  # level>=7

    def test_n2_templated_complete(self):
        n2 = bot.build_n2_templated(VALID_N1, "Scan", None, {"ips": ["203.0.113.7"]})
        for k in ("impact", "cause_racine", "recommandations"):
            self.assertTrue(n2.get(k))
        self.assertEqual(set(n2["recommandations"]), {"immediat", "court_terme", "long_terme"})
        self.assertIn("203.0.113.7", n2["iocs"])

    def test_circuit_breaker_open_and_reset(self):
        now = time.time()
        with redirect_stdout(io.StringIO()):
            for _ in range(bot.CB_FAIL_THRESHOLD):
                bot.breaker_record(False, now)
        self.assertTrue(bot.breaker_open(now))
        bot.breaker_record(True, now + bot.CB_COOLDOWN_SEC + 1)
        self.assertEqual(bot._cb["fails"], 0)

    def test_gc_prunes_stale_signatures(self):
        now = time.time()
        bot.sig_counter["old"] = (now - bot.FLOOD_WINDOW_SEC - 10, 3)
        bot.sig_counter["fresh"] = (now, 1)
        bot.gc_state(now)
        self.assertNotIn("old", bot.sig_counter)
        self.assertIn("fresh", bot.sig_counter)

    def test_gc_caps_processed_alerts(self):
        bot.PROCESSED_CAP = 100
        bot.processed_alerts.update(str(i) for i in range(150))
        bot.gc_state(time.time())
        self.assertLessEqual(len(bot.processed_alerts), 100)


# ---------------------------------------------------------------------------
# 2. Pipeline complet (boucle main) avec Ollama/TheHive mockés
# ---------------------------------------------------------------------------
class PipelineTests(BotTestBase):
    def test_single_alert_uses_llm(self):
        calls, llm = run_one_cycle([make_alert("a1")], lambda: dict(VALID_N1))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1], "llm")
        self.assertEqual(llm, 1)

    def test_exact_duplicate_deduped(self):
        a1 = make_alert("a1", src_ip="203.0.113.7")
        a2 = make_alert("a2", src_ip="203.0.113.7")  # même titre + IP
        calls, _ = run_one_cycle([a1, a2], lambda: dict(VALID_N1))
        self.assertEqual(len(calls), 1)  # le 2e est dédupliqué

    def test_distributed_flood_collapsed(self):
        # 40 alertes, même titre, IP différentes → dédup exacte inefficace,
        # mais la dédup par signature doit collapser au-delà du seuil.
        alerts = [make_alert(f"d{i}", src_ip=f"203.0.113.{i}") for i in range(40)]
        calls, _ = run_one_cycle(alerts, lambda: dict(VALID_N1))
        self.assertLessEqual(len(calls), bot.SIG_FLOOD_THRESHOLD)

    def test_volume_triggers_flood_mode_and_caps_llm(self):
        # 40 signatures DISTINCTES → pas de collapse, mais le débit dépasse
        # FLOOD_THRESHOLD → bascule en mode flood ; LLM plafonné par cycle.
        alerts = [make_alert(f"v{i}", title=f"Alert kind {chr(65 + i // 5)}{chr(65 + i % 5)}{i}",
                             src_ip=f"198.51.100.{i}") for i in range(40)]
        calls, llm = run_one_cycle(alerts, lambda: dict(VALID_N1))
        modes = [m for _, m in calls]
        self.assertLessEqual(llm, bot.MAX_LLM_PER_CYCLE)
        self.assertIn("flood", modes)

    def test_breaker_bounds_llm_calls_on_failure(self):
        # Ollama échoue toujours → le disjoncteur doit borner les appels.
        alerts = [make_alert(f"f{i}", title=f"Alert distinct {chr(65 + i)}",
                             src_ip=f"198.51.100.{i}") for i in range(10)]
        calls, llm = run_one_cycle(alerts, lambda: None)  # JSON invalide
        self.assertEqual(llm, bot.CB_FAIL_THRESHOLD)
        self.assertEqual(len(calls), 10)  # toutes enrichies (heuristique)

    def test_invalid_llm_falls_back(self):
        calls, _ = run_one_cycle([make_alert("a1")], lambda: {"garbage": 1})
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1], "heuristique")


# ---------------------------------------------------------------------------
# 3. PATCH TheHive : contenu de l'enrichissement
# ---------------------------------------------------------------------------
class PatchPayloadTests(BotTestBase):
    def _capture_patch(self, n1, n2, obs, mode):
        captured = {}

        class FakeResp:
            def read(self_inner):
                return b"{}"
            def __enter__(self_inner):
                return self_inner
            def __exit__(self_inner, *a):
                return False

        def fake_urlopen(req, data=None, timeout=None):
            captured["data"] = data.decode() if data else ""
            return FakeResp()

        orig = bot.urllib.request.urlopen
        bot.urllib.request.urlopen = fake_urlopen
        try:
            with redirect_stdout(io.StringIO()):
                bot.update_alert("X1", "DESC", n1, n2, obs, mode=mode)
        finally:
            bot.urllib.request.urlopen = orig
        return captured.get("data", "")

    def test_patch_contains_sections_and_idempotency_marker(self):
        body = self._capture_patch(dict(VALID_N1), None, {"ips": [], "hashes": [], "domains": []}, "llm")
        self.assertIn("Analyse IA SOC", body)        # marqueur d'idempotence
        self.assertIn("TRIAGE SOC N1", body)
        self.assertIn("DESC", body)                  # ancienne description conservée

    def test_patch_flood_banner(self):
        body = self._capture_patch(bot.fallback_n1(2, None), None,
                                   {"ips": [], "hashes": [], "domains": []}, "flood")
        self.assertIn("Mode anti-flood actif", body)


# ---------------------------------------------------------------------------
# 4. custom-w2thive : mapping de sévérité + payload
# ---------------------------------------------------------------------------
class W2ThiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = os.path.normpath(os.path.join(HERE, "..", "custom-w2thive.py"))
        sp = importlib.util.spec_from_file_location("w2thive", path)
        cls.w = importlib.util.module_from_spec(sp)
        sp.loader.exec_module(cls.w)

    def test_severity_mapping_and_payload(self):
        import json, tempfile
        captured = {}

        class FakeResp:
            def read(self_inner): return b"{}"
            def __enter__(self_inner): return self_inner
            def __exit__(self_inner, *a): return False

        def fake_urlopen(req, data=None, timeout=None):
            captured["url"] = req.full_url
            captured["body"] = json.loads(data.decode())
            captured["auth"] = req.get_header("Authorization")
            return FakeResp()

        alert = {"rule": {"level": 12, "description": "EternalBlue exploit attempt",
                          "groups": ["suricata", "ids"]},
                 "agent": {"name": "node-1"},
                 "data": {"src_ip": "203.0.113.7", "dest_ip": "10.244.0.5"}}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(alert, f)
            fpath = f.name
        self.w.sys.argv = ["custom-w2thive.py", fpath, "APIKEY123", "http://thehive:9000"]
        orig = self.w.urllib.request.urlopen
        self.w.urllib.request.urlopen = fake_urlopen
        try:
            self.w.send_alert()
        finally:
            self.w.urllib.request.urlopen = orig
            os.unlink(fpath)

        self.assertTrue(captured["url"].endswith("/api/alert"))  # TheHive 4 : pas de /v1
        self.assertEqual(captured["body"]["severity"], 4)        # level 12 → sev 4
        self.assertIn("suricata", captured["body"]["tags"])
        self.assertEqual(captured["auth"], "Bearer APIKEY123")


if __name__ == "__main__":
    unittest.main(verbosity=2)
