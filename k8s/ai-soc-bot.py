#!/usr/bin/env python3
"""
AI SOC Bot v3 — Triage N1 + Investigation N2 avec sortie JSON stricte
=====================================================================
Améliorations vs v2 :
  - Ollama format=json (sortie strictement valide ; retry sur parse fail)
  - Schémas N1/N2 validés ; champs obligatoires contrôlés
  - Lookup table : signatures Suricata → contexte enrichi + mapping MITRE
  - Déduplication : alertes identiques < DEDUP_WINDOW_SEC ignorées
  - Floor de sévérité déterministe : si rule.level >= 7, urgence ≥ HAUTE
  - Extraction d'observables (IPs, hashes, domaines) injectée dans TheHive
  - Fallback heuristique si le LLM échoue (jamais de sortie pourrie dans TheHive)

Pipeline : Alerte TheHive → KB Suricata → Prompt → LLM(JSON) → validation
           → floor de sévérité → N2 si vrai positif → IOCs → PATCH TheHive
"""
import time, json, re, hashlib, urllib.request, urllib.error, os, sys
from collections import deque

# ===== Configuration (env-driven) =====
THEHIVE_URL       = os.environ.get('THEHIVE_URL', 'http://thehive:9000')
THEHIVE_API_KEY   = os.environ.get('THEHIVE_API_KEY', '')
OLLAMA_URL        = os.environ.get('OLLAMA_URL', 'http://ollama:11434/api/generate')
OLLAMA_MODEL      = os.environ.get('OLLAMA_MODEL', 'qwen2:1.5b')
POLL_INTERVAL     = int(os.environ.get('POLL_INTERVAL', '15'))
DEDUP_WINDOW_SEC  = int(os.environ.get('DEDUP_WINDOW_SEC', '300'))

# Protection anti-flood / DDoS (cf. « Résilience face au DDoS » dans le rapport)
FLOOD_WINDOW_SEC    = int(os.environ.get('FLOOD_WINDOW_SEC', '60'))
FLOOD_THRESHOLD     = int(os.environ.get('FLOOD_THRESHOLD', '30'))
MAX_LLM_PER_CYCLE   = int(os.environ.get('MAX_LLM_PER_CYCLE', '5'))
SIG_FLOOD_THRESHOLD = int(os.environ.get('SIG_FLOOD_THRESHOLD', '15'))
CB_FAIL_THRESHOLD   = int(os.environ.get('CB_FAIL_THRESHOLD', '3'))
CB_COOLDOWN_SEC     = int(os.environ.get('CB_COOLDOWN_SEC', '120'))
PROCESSED_CAP       = int(os.environ.get('PROCESSED_CAP', '5000'))

processed_alerts = set()
dedup_cache = {}              # key -> (timestamp_first_seen, count)
arrival_times = deque()       # timestamps des alertes nouvelles (fenêtre glissante)
sig_counter = {}              # signature IP-agnostique -> (first_ts, count)
_cb = {"fails": 0, "open_until": 0.0}   # état du disjoncteur Ollama

# ===== Knowledge base Suricata =====
# Couvre les signatures rencontrées en démo Nmap + quelques classiques.
# Chaque entrée : (regex, contexte FR, type_attaque, MITRE technique, urgence_min).
SURICATA_KB = [
    (r'STREAM excessive retransmissions',
     "Trafic TCP avec rétransmissions excessives — typique d'un scan agressif ou d'une congestion réseau.",
     "Scan_reseau", "T1046", "BASSE"),
    (r'STREAM Packet with invalid ack',
     "Paquet TCP avec ACK invalide — signature classique de scan furtif (Nmap -sS, -sA).",
     "Scan_reseau", "T1046", "MOYENNE"),
    (r'STREAM ESTABLISHED invalid ack',
     "ACK invalide sur connexion établie — peut signaler un scan ou une tentative d'évasion IDS.",
     "Scan_reseau", "T1046", "MOYENNE"),
    (r'TLS invalid SSLv2 header',
     "En-tête SSLv2 invalide — Nmap version-probe testant des protocoles obsolètes.",
     "Reconnaissance", "T1592", "BASSE"),
    (r'TLS invalid record',
     "Record TLS malformé — souvent un scan de version ou tentative d'exploit TLS.",
     "Reconnaissance", "T1592", "BASSE"),
    (r'Applayer Detect protocol only one direction',
     "Protocole applicatif détecté dans un seul sens — caractéristique d'une connexion incomplète (scan).",
     "Scan_reseau", "T1046", "BASSE"),
    (r'ET INFO SSH-2\.0',
     "Bannière SSH observée — phase de reconnaissance ou prise d'empreinte.",
     "Reconnaissance", "T1592", "BASSE"),
    (r'rootcheck',
     "Anomalie système détectée par Wazuh rootcheck — possible compromission hôte.",
     "Persistance", "T1543", "HAUTE"),
    (r'EternalBlue|MS17-010',
     "Tentative d'exploitation EternalBlue (CVE-2017-0144) — exploit critique sur SMB.",
     "Exploitation", "T1210", "CRITIQUE"),
    (r'brute|auth.*fail|authentication failure',
     "Tentatives d'authentification multiples — possible brute force.",
     "Brute_force", "T1110", "HAUTE"),
    (r'malware|trojan|backdoor',
     "Signature de logiciel malveillant connu.",
     "Malware", "T1059", "CRITIQUE"),
]

def lookup_suricata(text):
    """Retourne le 1er match KB sous forme de dict, ou None."""
    for rx, ctx, ta, mitre, urg in SURICATA_KB:
        if re.search(rx, text or "", re.IGNORECASE):
            return {"context": ctx, "type_attaque": ta, "mitre": mitre, "urgence_min": urg}
    return None

# ===== Prompts JSON-structurés =====
# qwen2:0.5b suit raisonnablement les formats avec un exemple en few-shot.
PROMPT_N1 = """Tu es un analyste SOC niveau 1 (Triage). Analyse l'alerte ci-dessous et retourne UNIQUEMENT un JSON valide, rien d'autre.

ALERTE :
- Titre : {title}
- Description : {description}
- Sévérité Wazuh : {severity}
- Contexte signature (knowledge base interne) : {context}

Schéma JSON STRICT à respecter :
{{
  "verdict": "VRAI_POSITIF" ou "FAUX_POSITIF",
  "urgence": "CRITIQUE" ou "HAUTE" ou "MOYENNE" ou "BASSE",
  "type_attaque": "Scan_reseau" / "Exploitation" / "Brute_force" / "Reconnaissance" / "DDoS" / "Malware" / "Anomalie" / "Faux_positif_connu",
  "mitre_technique": "ID MITRE ATT&CK sous la forme Txxxx (ex: T1046, T1110)",
  "justification": "2 à 3 phrases en français expliquant ton verdict"
}}

Exemple correct pour un scan Nmap :
{{"verdict":"VRAI_POSITIF","urgence":"MOYENNE","type_attaque":"Scan_reseau","mitre_technique":"T1046","justification":"La signature 'STREAM Packet with invalid ack' est typique d'un scan TCP furtif. L'IP source est externe au cluster, ce qui renforce la probabilité d'un acte malveillant. Surveiller les connexions suivantes."}}

Réponds maintenant pour l'alerte ci-dessus, en JSON strict :"""

PROMPT_N2 = """Tu es un analyste SOC niveau 2. Analyse l'alerte ci-dessous et produis un rapport d'investigation JSON.

ALERTE À ANALYSER :
- Titre : {title}
- Description : {description}
- Triage N1 (résumé) : {n1_summary}
- Contexte signature : {context}

CONSIGNE IMPORTANTE : Génère du contenu SPÉCIFIQUE à CETTE alerte. NE RECOPIE PAS l'exemple ci-dessous, il sert UNIQUEMENT à illustrer le format attendu. Tous les champs doivent contenir tes propres mots, fondés sur l'alerte réelle ci-dessus. Si tu ne sais pas, écris « non déterminable depuis l'alerte » plutôt qu'un texte générique.

EXEMPLE de sortie (pour une AUTRE alerte, un scan Nmap fictif — NE PAS RECOPIER) :
{{
  "impact": "Reconnaissance du périmètre réseau interne par un acteur externe non authentifié. Aucune compromission active observée à ce stade.",
  "perimetre": "Les services exposés sur la plage 10.244.0.0/16 du cluster Kubernetes, principalement les pods Wazuh et SOC.",
  "cause_racine": "Absence de filtrage en bordure permettant à des paquets SYN d'atteindre les pods. Détection via la signature Suricata ET STREAM.",
  "chaine_attaque": ["Reconnaissance par balayage SYN depuis l'IP 192.0.2.42", "Cartographie des services exposés", "Préparation d'une exploitation ciblée"],
  "recommandations": {{
    "immediat": "Bloquer l'IP 192.0.2.42 au niveau du firewall périphérique et alerter l'astreinte SOC.",
    "court_terme": "Auditer les ports exposés ces 24 dernières heures via les logs Suricata et corréler avec d'autres signatures de scan.",
    "long_terme": "Mettre en œuvre un service mesh avec mTLS pour empêcher la cartographie passive."
  }},
  "iocs": ["192.0.2.42"],
  "mitre_technique": "T1046",
  "confiance": "HAUTE"
}}

Maintenant produis ton propre JSON, spécifique à l'alerte donnée plus haut. Réponds en français, JSON strict uniquement, pas de texte avant ou après :"""

# ===== Extraction d'observables =====
IP_RE     = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
HASH_RE   = re.compile(r'\b[a-fA-F0-9]{32,64}\b')
DOMAIN_RE = re.compile(r'\b[a-zA-Z0-9-]{2,}\.[a-zA-Z0-9-]+\.[a-zA-Z]{2,}\b')

def extract_iocs(text):
    """Extrait IPs publiques + hashes + domaines depuis un texte d'alerte."""
    iocs = {"ips": [], "hashes": [], "domains": []}
    for ip in set(IP_RE.findall(text or "")):
        if ip.startswith("10.244.") or ip.startswith("10.96.") or ip == "127.0.0.1" or ip.startswith("172.17."):
            continue  # IPs internes K8s, sans intérêt
        iocs["ips"].append(ip)
    iocs["hashes"]  = list(set(HASH_RE.findall(text or "")))
    iocs["domains"] = [d for d in set(DOMAIN_RE.findall(text or "")) if not d.endswith(".cluster.local")]
    return iocs

# ===== Déduplication =====
URGENCE_RANK = {"BASSE": 0, "MOYENNE": 1, "HAUTE": 2, "CRITIQUE": 3}

def dedup_key(title, description):
    """Clé courte combinant titre + 1ère IP source détectée."""
    src = IP_RE.search(description or "")
    src_ip = src.group(0) if src else ""
    raw = f"{title}|{src_ip}".lower()
    return hashlib.sha256(raw.encode()).hexdigest()[:16]

def is_duplicate(key):
    """True si la clé a déjà été vue dans la fenêtre."""
    now = time.time()
    expired = [k for k, (t, _) in dedup_cache.items() if now - t > DEDUP_WINDOW_SEC]
    for k in expired:
        del dedup_cache[k]
    if key in dedup_cache:
        ts, count = dedup_cache[key]
        dedup_cache[key] = (ts, count + 1)
        return True
    dedup_cache[key] = (now, 1)
    return False

# ===== Protection anti-flood / DDoS =====
# Un DDoS génère des milliers d'alertes quasi identiques. Sans garde-fou, le
# pipeline IA (1 appel LLM par alerte, ~30 s–2 min sur CPU) se sature lui-même
# et fait tomber le cluster : l'attaque réussit via notre propre couche
# d'analyse. On protège le pipeline par 3 mécanismes complémentaires :
#   1. dédup par signature IP-agnostique : rattrape les floods DISTRIBUÉS que
#      la dédup exacte (titre + IP) laisse passer (chaque IP = clé différente).
#   2. mode flood : si le débit d'alertes dépasse FLOOD_THRESHOLD, on bascule
#      tout le triage en HEURISTIQUE déterministe (zéro appel LLM).
#   3. budget LLM borné par cycle + disjoncteur sur Ollama (échecs répétés).
NUM_RE = re.compile(r'\d+')

def normalize_signature(title):
    """Clé de signature indépendante des IP/ports/nombres — pour détecter un
    flood distribué (mêmes alertes, sources variées)."""
    return NUM_RE.sub('#', (title or '').lower()).strip()[:120]

def record_arrival(now):
    """Fenêtre glissante des arrivées ; retourne le débit courant."""
    arrival_times.append(now)
    cutoff = now - FLOOD_WINDOW_SEC
    while arrival_times and arrival_times[0] < cutoff:
        arrival_times.popleft()
    return len(arrival_times)

def sig_flood(signature, now):
    """Compteur par signature sur la fenêtre ; True si la signature dépasse le
    seuil (campagne de flood ciblée à collapser)."""
    ts, count = sig_counter.get(signature, (now, 0))
    if now - ts > FLOOD_WINDOW_SEC:
        ts, count = now, 0
    count += 1
    sig_counter[signature] = (ts, count)
    return count > SIG_FLOOD_THRESHOLD

def breaker_open(now):
    return now < _cb["open_until"]

def breaker_record(success, now):
    """Disjoncteur : CB_FAIL_THRESHOLD échecs LLM consécutifs → on coupe les
    appels Ollama pendant CB_COOLDOWN_SEC (le triage continue en heuristique)."""
    if success:
        _cb["fails"] = 0
        return
    _cb["fails"] += 1
    if _cb["fails"] >= CB_FAIL_THRESHOLD:
        _cb["open_until"] = now + CB_COOLDOWN_SEC
        _cb["fails"] = 0
        print(f"⛔ Circuit breaker Ollama OUVERT {CB_COOLDOWN_SEC}s → triage heuristique")

def gc_state(now):
    """Borne les structures d'état pour qu'un flood PROLONGÉ ne fasse pas fuir
    la mémoire du bot (sinon l'outil anti-DoS finit par s'auto-OOM, 128 Mi).
      - sig_counter : purge des signatures dont la fenêtre est expirée.
      - processed_alerts : cap dur. L'idempotence DURABLE reste assurée par le
        marqueur inséré dans la description de l'alerte TheHive (un PATCH déjà
        appliqué est détecté même après ce reset)."""
    stale = [s for s, (ts, _) in sig_counter.items() if now - ts > FLOOD_WINDOW_SEC]
    for s in stale:
        del sig_counter[s]
    if len(processed_alerts) > PROCESSED_CAP:
        processed_alerts.clear()

# ===== Appels API =====
def get_alerts():
    """Récupère les alertes les plus récentes d'abord (limite : 50).

    Pourquoi tri desc + limite : sans tri, TheHive renvoie un ordre arbitraire
    et les alertes fraîchement créées (celles qu'un opérateur va cliquer en
    premier dans l'UI) peuvent attendre des heures derrière une file d'alertes
    anciennes. On veut enrichir le « haut de la pile » en priorité."""
    try:
        # TheHive 4 API: POST /api/alert/_search?range=...&sort=...
        req = urllib.request.Request(
            f"{THEHIVE_URL}/api/alert/_search?range=0-50&sort=-createdAt",
            method='POST')
        req.add_header('Authorization', f'Bearer {THEHIVE_API_KEY}')
        req.add_header('Content-Type', 'application/json')
        r = urllib.request.urlopen(req, json.dumps({"query": {}}).encode(), timeout=30)
        return json.loads(r.read())
    except Exception as e:
        print(f"⚠️ TheHive: {e}")
        return []

def call_ollama_json(prompt, max_retries=2):
    """Appelle Ollama en mode JSON strict avec retry sur parse fail."""
    payload = {
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "format": "json",       # mode JSON natif d'Ollama
        "stream": False,
        "options": {"temperature": 0.1, "num_predict": 600}
    }
    for attempt in range(max_retries + 1):
        try:
            req = urllib.request.Request(OLLAMA_URL)
            req.add_header('Content-Type', 'application/json')
            r = urllib.request.urlopen(req, json.dumps(payload).encode(), timeout=300)
            raw = json.loads(r.read()).get("response", "")
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                if attempt < max_retries:
                    print(f"⚠️ JSON invalide (tentative {attempt+1}), retry…")
        except Exception as e:
            print(f"⚠️ Ollama (tentative {attempt+1}) : {e}")
    return None

# ===== Validation =====
N1_REQUIRED = {"verdict", "urgence", "type_attaque", "mitre_technique", "justification"}
N2_REQUIRED = {"impact", "cause_racine", "recommandations"}

def validate_n1(obj):
    if not isinstance(obj, dict): return False
    if not N1_REQUIRED.issubset(obj.keys()): return False
    if obj.get("verdict") not in ("VRAI_POSITIF", "FAUX_POSITIF"): return False
    if obj.get("urgence") not in URGENCE_RANK: return False
    return True

# ===== N2 déterministe (templated) =====
# qwen2:1.5b sur CPU ne produit pas de N2 free-form fiable : il oscille entre
# placeholders copiés du schéma et recopie verbatim de l'exemple du prompt.
# Plutôt que de publier des analyses factuellement fausses, on construit le N2
# à partir d'éléments réels : observables extraits, contexte KB Suricata,
# verdict N1, type d'attaque. C'est l'approche playbook des SOAR de production.

RECOS_PAR_TYPE = {
    "Scan_reseau": {
        "immediat": "Identifier la source du scan et l'inscrire en liste de blocage temporaire sur la NetworkPolicy ou le firewall périphérique. Notifier l'astreinte SOC.",
        "court_terme": "Auditer les ports réellement exposés vers Internet sur les 24 dernières heures ; corréler avec les autres alertes Suricata (\"ET STREAM\", \"SCAN\") émanant de la même IP.",
        "long_terme": "Évaluer la mise en place d'un service mesh (Istio/Linkerd) avec mTLS pour rendre la cartographie passive inopérante ; instaurer une rotation périodique des ports applicatifs non standard.",
    },
    "Brute_force": {
        "immediat": "Verrouiller temporairement le compte ciblé et bannir l'IP source via fail2ban ou équivalent.",
        "court_terme": "Imposer la rotation du mot de passe ciblé, activer le MFA si applicable, et auditer les autres comptes sollicités par la même IP.",
        "long_terme": "Déployer un broker d'authentification central (Keycloak, Vault), généraliser MFA et fixer une politique de rate-limiting au niveau de l'ingress.",
    },
    "Exploitation": {
        "immediat": "Isoler le pod/service ciblé du reste du cluster (NetworkPolicy deny-all), conserver une mémoire forensique du pod (\"kubectl debug\" ou snapshot), et alerter le SOC N3.",
        "court_terme": "Identifier la version vulnérable, déployer le correctif amont, et lancer un scan d'intégrité des fichiers du conteneur (Wazuh syscheck).",
        "long_terme": "Mettre en place un pipeline de scan d'images (Trivy, Checkov) bloquant à la CI, et activer Pod Security Standards en mode restricted.",
    },
    "Reconnaissance": {
        "immediat": "Enregistrer l'IP source dans la liste de surveillance et corréler avec les autres événements en provenance de cette IP sur les dernières 24 heures.",
        "court_terme": "Réviser l'inventaire des services exposés et confirmer leur intentionnalité ; durcir les bannières applicatives pour réduire l'empreinte d'identification.",
        "long_terme": "Déployer un système de honeypot léger pour détourner et qualifier ce type de reconnaissance.",
    },
    "DDoS": {
        "immediat": "Activer le rate-limiting au niveau de l'ingress et notifier le fournisseur de transit pour scrubbing en amont.",
        "court_terme": "Analyser les patterns de trafic pour distinguer DDoS distribué de pic légitime ; ajuster les seuils HPA en conséquence.",
        "long_terme": "Souscrire un service anti-DDoS managé (Cloudflare, AWS Shield) ou déployer une appliance L7 dédiée.",
    },
    "Malware": {
        "immediat": "Mettre le pod/host concerné en quarantaine réseau et capturer les hash d'éventuels binaires suspects pour analyse Cortex (VirusTotal).",
        "court_terme": "Lancer un scan antivirus complet, vérifier l'intégrité des images conteneur déployées (signatures), et auditer les pulls Docker récents.",
        "long_terme": "Activer l'admission de signatures d'images (Cosign/Sigstore) dans le cluster, et instaurer un registre privé d'images approuvées.",
    },
    "Anomalie": {
        "immediat": "Vérifier le contexte applicatif et le caractère normal de l'événement (cron, batch, déploiement en cours) avant toute action.",
        "court_terme": "Recouper avec les changements récents (commit Git, déploiement) ; valider que l'anomalie ne reflète pas un faux positif d'une nouvelle règle.",
        "long_terme": "Affiner la baseline comportementale et la knowledge base Suricata pour réduire les anomalies non actionnables.",
    },
    "Faux_positif_connu": {
        "immediat": "Aucune action immédiate requise — alerte classée comme faux positif connu.",
        "court_terme": "Documenter le pattern dans la knowledge base pour court-circuiter ce type d'alerte en triage automatique.",
        "long_terme": "Affiner la règle Suricata correspondante (ajustement seuil ou exclusion contextuelle) pour supprimer le bruit à la source.",
    },
}

IMPACT_PAR_VERDICT = {
    "CRITIQUE": "Risque opérationnel élevé : la signature détectée correspond à une activité offensive caractérisée et exige une réponse immédiate.",
    "HAUTE": "Risque opérationnel significatif : l'événement présente des indices forts d'activité malveillante en cours.",
    "MOYENNE": "Risque modéré : l'événement mérite une investigation contextuelle pour déterminer s'il est isolé ou s'inscrit dans un schéma plus large.",
    "BASSE": "Risque faible : événement de fond susceptible d'être bénin mais traçable pour corrélation ultérieure.",
}

def build_n2_templated(n1_obj, title, kb, iocs):
    """Construit un N2 RCA déterministe à partir d'éléments réels.

    Avantages vs LLM free-form sur petit modèle (qwen2:1.5b/0.5b) :
    - Toujours publié (jamais rejeté)
    - Factuellement correct (utilise les IPs et signatures réelles)
    - Recommandations alignées sur le type d'attaque (catalogue de
      playbooks ci-dessus)
    - Latence quasi nulle (pas d'appel LLM N2)
    """
    urgence = n1_obj.get("urgence", "BASSE")
    type_att = n1_obj.get("type_attaque", "Anomalie")
    mitre = n1_obj.get("mitre_technique", "T1078")

    src_ips = iocs.get("ips", []) if iocs else []
    src_ip_str = src_ips[0] if src_ips else "inconnue"

    # Impact : verdict + signature
    impact = (
        f"{IMPACT_PAR_VERDICT.get(urgence, IMPACT_PAR_VERDICT['BASSE'])} "
        f"Signature déclenchée : « {title[:120]} »."
    )

    # Périmètre : KB context si dispo, sinon générique
    perimetre = (
        kb["context"] if (kb and kb.get("context"))
        else "Périmètre à confirmer manuellement à partir des observables ci-dessous."
    )

    # Cause racine : KB ou hypothèse type_attaque
    cause_racine = (
        f"Détection par Suricata d'un motif correspondant à : {kb['context']}"
        if (kb and kb.get("context"))
        else f"Activité de type « {type_att} » observée depuis l'IP {src_ip_str}, "
             f"susceptible de relever de la technique MITRE {mitre}."
    )

    # Chaîne d'attaque : 3 étapes basées sur type_attaque
    chaine = [
        f"Détection initiale : {title[:80]} (depuis {src_ip_str})",
        f"Classification N1 : {type_att} / {urgence} / {mitre}",
        f"Action requise : exécuter les recommandations immédiates ci-dessous",
    ]

    # Recommandations : catalogue par type_attaque
    recos = RECOS_PAR_TYPE.get(type_att, RECOS_PAR_TYPE["Anomalie"])

    # IoCs : on remonte les vraies IPs et domaines
    ioc_list = []
    ioc_list.extend(iocs.get("ips", []))
    ioc_list.extend(iocs.get("hashes", []))
    ioc_list.extend(iocs.get("domains", []))

    confiance = "HAUTE" if (kb or urgence in ("CRITIQUE", "HAUTE")) else "MOYENNE"

    return {
        "impact": impact,
        "perimetre": perimetre,
        "cause_racine": cause_racine,
        "chaine_attaque": chaine,
        "recommandations": dict(recos),
        "iocs": ioc_list,
        "mitre_technique": mitre,
        "confiance": confiance,
        "templated": True,  # marqueur interne (non rendu)
    }

def normalize_n2(obj, n1_obj=None):
    """Tolère les variations courantes de qwen2:1.5b sur le schéma N2.

    Le LLM produit souvent du contenu utile mais avec des écarts mineurs :
    - 'recommandations.immediat' à plat au lieu d'un dict imbriqué
    - 'Mitre_technique' avec majuscule au lieu de 'mitre_technique'
    - 'Txxxx' placeholder recopié quand il ne sait pas
    On corrige ces défauts avant validation pour éviter de jeter de bonnes
    analyses pour de mauvaises raisons."""
    if not isinstance(obj, dict):
        return obj
    # 1. Recommandations à plat -> dict
    if not isinstance(obj.get("recommandations"), dict):
        rec = {}
        for k in ("immediat", "court_terme", "long_terme"):
            v = obj.pop(f"recommandations.{k}", None) or obj.pop(f"Recommandations.{k}", None)
            if v:
                rec[k] = v
        if rec:
            obj["recommandations"] = rec
    # 2. Casse alternative sur mitre_technique
    if "mitre_technique" not in obj:
        for alt in ("Mitre_technique", "mitre", "MITRE", "MITRE_technique"):
            if alt in obj:
                obj["mitre_technique"] = obj.pop(alt)
                break
    # 3. Si MITRE invalide (Txxxx, vide, mauvais format) -> fallback sur N1
    mt = (obj.get("mitre_technique") or "").strip()
    if not (mt.lower().startswith("t") and len(mt) >= 4 and mt[1:].isdigit()):
        if n1_obj and n1_obj.get("mitre_technique"):
            obj["mitre_technique"] = n1_obj["mitre_technique"]
    # 4. Champs optionnels manquants -> défauts neutres
    obj.setdefault("perimetre", "Non déterminable depuis l'alerte")
    obj.setdefault("chaine_attaque", [])
    obj.setdefault("iocs", [])
    obj.setdefault("confiance", "MOYENNE")
    return obj

# Marqueurs explicites prouvant un copier-coller exact des placeholders du
# prompt — on ne rejette QUE ces cas-là, pour ne pas être trop sévère.
N2_HARD_PLACEHOLDERS = (
    "description en 1-2 phrases",
    "systèmes ou données potentiellement affectés",
    "pas de cause racine pour cette signature",
    "ips / hashes / domaines visibles",
    "action urgente (minutes)",
    "action 24-48h",
)

def validate_n2(obj):
    """Validation tolérante : on accepte si la structure de base est là,
    quitte à publier un N2 imparfait. Mieux vaut un N2 visible et
    perfectible qu'aucun N2 du tout (qwen2:1.5b sur CPU = limites
    connues, documentées au chapitre 4 du mémoire)."""
    if not isinstance(obj, dict): return False
    # Champs obligatoires
    for k in ("impact", "cause_racine", "recommandations"):
        if not obj.get(k):
            return False
    # Recommandations doit être un dict avec au moins une des 3 sous-clés
    rec = obj.get("recommandations")
    if not isinstance(rec, dict): return False
    if not any(rec.get(k) for k in ("immediat", "court_terme", "long_terme")):
        return False
    # Refus du copier-coller EXACT des placeholders évidents du prompt
    flat = json.dumps(obj, ensure_ascii=False).lower()
    if any(marker in flat for marker in N2_HARD_PLACEHOLDERS):
        return False
    return True

# ===== Floor de sévérité (déterministe) =====
def apply_severity_floor(n1_obj, severity_int, kb):
    floor = "BASSE"
    if severity_int >= 12:
        floor = "CRITIQUE"
    elif severity_int >= 7:
        floor = "HAUTE"
    elif severity_int >= 4:
        floor = "MOYENNE"
    if kb and URGENCE_RANK[kb["urgence_min"]] > URGENCE_RANK[floor]:
        floor = kb["urgence_min"]
    if URGENCE_RANK.get(n1_obj.get("urgence", "BASSE"), 0) < URGENCE_RANK[floor]:
        n1_obj["urgence"]  = floor
        n1_obj["floor_appliqué"] = True
    return n1_obj

# ===== Fallback heuristique =====
def fallback_n1(severity_int, kb):
    """Sortie déterministe si Ollama échoue ou produit du JSON invalide."""
    return {
        "verdict": "VRAI_POSITIF" if (severity_int >= 7 or kb) else "FAUX_POSITIF",
        "urgence": (kb or {}).get("urgence_min", ("HAUTE" if severity_int >= 7 else "BASSE")),
        "type_attaque": (kb or {}).get("type_attaque", "Anomalie"),
        "mitre_technique": (kb or {}).get("mitre", "T1078"),
        "justification": "Analyse heuristique de fallback (LLM indisponible). Verdict basé sur la sévérité Wazuh et la knowledge base interne.",
        "fallback": True
    }

# ===== Rendu Markdown =====
def render_n1(o):
    floor = " *(floor appliqué)*" if o.get("floor_appliqué") else ""
    fb = " ⚠️ *fallback heuristique*" if o.get("fallback") else ""
    return (
        f"- **Verdict** : `{o['verdict']}`{fb}\n"
        f"- **Urgence** : `{o['urgence']}`{floor}\n"
        f"- **Type d'attaque** : {o['type_attaque']}\n"
        f"- **MITRE ATT&CK** : `{o['mitre_technique']}`\n"
        f"- **Justification** : {o['justification']}"
    )

def render_n2(o):
    chain = o.get("chaine_attaque") or []
    chain_str = " → ".join(map(str, chain)) if isinstance(chain, list) else str(chain)
    rec = o.get("recommandations") or {}
    iocs = o.get("iocs") or []
    iocs_str = ", ".join(map(str, iocs)) if iocs else "_aucun extrait par le LLM_"
    return (
        f"- **Impact** : {o.get('impact','-')}\n"
        f"- **Périmètre** : {o.get('perimetre','-')}\n"
        f"- **Cause racine** : {o.get('cause_racine','-')}\n"
        f"- **Chaîne d'attaque** : {chain_str}\n"
        f"- **Recommandations** :\n"
        f"    - IMMÉDIAT — {rec.get('immediat','-')}\n"
        f"    - COURT TERME — {rec.get('court_terme','-')}\n"
        f"    - LONG TERME — {rec.get('long_terme','-')}\n"
        f"- **MITRE ATT&CK** : `{o.get('mitre_technique','-')}` | **Confiance** : {o.get('confiance','-')}\n"
        f"- **IOCs (LLM)** : {iocs_str}"
    )

# ===== PATCH TheHive =====
def update_alert(aid, old_desc, n1_obj, n2_obj, observables, mode='llm'):
    out  = "\n\n---\n## 🤖 Analyse IA SOC Automatisée (v3 — qwen2)\n"
    if mode == 'flood':
        out += ("\n> ⚠️ **Mode anti-flood actif** : pic d'alertes détecté (possible DDoS). "
                "Triage **heuristique déterministe** appliqué pour préserver le pipeline "
                "(aucun appel LLM). L'analyse LLM est réservée aux alertes hors-pic.\n")
    out += "\n### 📋 TRIAGE SOC N1\n" + render_n1(n1_obj) + "\n"
    if n2_obj:
        out += "\n### 🔍 INVESTIGATION SOC N2 (RCA)\n" + render_n2(n2_obj) + "\n"
    if any(observables.values()):
        out += "\n### 🎯 Observables extraits du payload\n"
        if observables["ips"]:     out += "- **IPs publiques** : " + ", ".join(f"`{x}`" for x in observables["ips"]) + "\n"
        if observables["hashes"]:  out += "- **Hashes** : " + ", ".join(f"`{x}`" for x in observables["hashes"]) + "\n"
        if observables["domains"]: out += "- **Domaines** : " + ", ".join(f"`{x}`" for x in observables["domains"]) + "\n"
    out += f"\n> *Analyse générée par `{OLLAMA_MODEL}`. Validation humaine requise avant toute action.*\n"
    try:
        req = urllib.request.Request(f"{THEHIVE_URL}/api/alert/{aid}", method='PATCH')
        req.add_header('Authorization', f'Bearer {THEHIVE_API_KEY}')
        req.add_header('Content-Type', 'application/json')
        urllib.request.urlopen(req, json.dumps({"description": old_desc + out}).encode(), timeout=30)
        print(f"✅ Alerte {aid} enrichie")
    except Exception as e:
        print(f"❌ PATCH: {e}")

# ===== Boucle principale =====
def main():
    sev_lbl = {1:'BASSE', 2:'MOYENNE', 3:'HAUTE', 4:'CRITIQUE'}
    print(f"🤖 AI SOC Bot v3 | Model={OLLAMA_MODEL} | DedupWindow={DEDUP_WINDOW_SEC}s | Poll={POLL_INTERVAL}s")
    print(f"🛡️  Anti-flood | window={FLOOD_WINDOW_SEC}s threshold={FLOOD_THRESHOLD} "
          f"sigThreshold={SIG_FLOOD_THRESHOLD} maxLLM/cycle={MAX_LLM_PER_CYCLE}")
    while True:
        try:
            llm_budget = MAX_LLM_PER_CYCLE   # budget LLM borné par cycle de poll
            gc_state(time.time())            # borne l'état (anti-fuite mémoire sous flood)
            for a in get_alerts():
                aid = a.get('_id')
                if not aid or aid in processed_alerts:
                    continue
                desc = a.get('description', '') or ''
                if "## 🤖 Analyse IA SOC" in desc or "### 🤖 Analyse IA SOC" in desc:
                    processed_alerts.add(aid); continue

                title = a.get('title', '?')
                severity_int = a.get('severity', 2)
                severity_lbl_str = sev_lbl.get(severity_int, '?')
                short_desc = desc[:800]
                now = time.time()

                # 1. Déduplication exacte (titre + IP source)
                key = dedup_key(title, short_desc)
                if is_duplicate(key):
                    print(f"⏭️  Duplicat ignoré : {title[:60]}…")
                    processed_alerts.add(aid)
                    continue

                # 2. Dédup par signature IP-agnostique → collapse des floods DISTRIBUÉS
                signature = normalize_signature(title)
                if sig_flood(signature, now):
                    print(f"🌊 Flood collapsé (signature répétée) : {title[:60]}…")
                    processed_alerts.add(aid)
                    continue

                # 3. Débit courant sur la fenêtre → bascule en mode flood ?
                rate = record_arrival(now)
                flood_mode = rate > FLOOD_THRESHOLD

                # Lookup KB Suricata
                kb = lookup_suricata(title + " " + short_desc)
                kb_ctx = kb["context"] if kb else "Pas de contexte préenregistré pour cette signature."

                tag = "🌊 FLOOD" if flood_mode else ("KB=oui" if kb else "KB=non")
                print(f"\n🚨 {title}  [sev={severity_lbl_str}]  rate={rate}/{FLOOD_WINDOW_SEC}s  {tag}")

                # Décision : LLM uniquement hors-flood, budget dispo, breaker fermé
                use_llm = (not flood_mode) and (llm_budget > 0) and (not breaker_open(now))
                if use_llm:
                    n1_prompt = PROMPT_N1.format(
                        title=title, description=short_desc,
                        severity=severity_lbl_str, context=kb_ctx
                    )
                    n1_obj = call_ollama_json(n1_prompt)
                    ok = validate_n1(n1_obj or {})
                    breaker_record(ok, now)
                    if ok:
                        llm_budget -= 1
                        mode = 'llm'
                    else:
                        print("⚠️  N1 invalide → fallback heuristique")
                        n1_obj = fallback_n1(severity_int, kb)
                        mode = 'heuristique'
                else:
                    reason = "flood" if flood_mode else ("breaker" if breaker_open(now) else "budget LLM épuisé")
                    print(f"⚙️  Triage heuristique ({reason}) — pipeline LLM préservé")
                    n1_obj = fallback_n1(severity_int, kb)
                    mode = 'flood' if flood_mode else 'heuristique'

                n1_obj = apply_severity_floor(n1_obj, severity_int, kb)
                print(f"📋 N1: {n1_obj['verdict']} / {n1_obj['urgence']} / {n1_obj['type_attaque']} / MITRE {n1_obj['mitre_technique']} [{mode}]")

                # N2 si vrai positif — approche templated déterministe (pas de LLM,
                #  donc sans impact sur la charge même sous flood)
                n2_obj = None
                if n1_obj["verdict"] == "VRAI_POSITIF":
                    obs_for_n2 = extract_iocs(title + " " + desc)
                    n2_obj = build_n2_templated(n1_obj, title, kb, obs_for_n2)

                # Observables
                obs = extract_iocs(title + " " + desc)

                # PATCH TheHive
                update_alert(aid, desc, n1_obj, n2_obj, obs, mode=mode)
                processed_alerts.add(aid)

        except KeyboardInterrupt:
            print("\n🛑 Arrêt."); sys.exit(0)
        except Exception as e:
            print(f"⚠️ Erreur boucle : {e}")
        time.sleep(POLL_INTERVAL)

if __name__ == "__main__":
    main()
