#!/usr/bin/env python3
"""
AI SOC Bot v2 — Analyse Automatisée SOC N1/N2 avec RCA Structuré
================================================================
Ce bot surveille TheHive en boucle. Pour chaque alerte non traitée :
  1. Triage SOC N1 : Détermine si c'est un vrai positif ou un faux positif
  2. Investigation SOC N2 : Analyse l'impact et le périmètre (si vrai positif)
  3. RCA Structuré : Identifie la cause racine avec un format standardisé
  4. Recommandation : Propose des mesures correctives SANS les exécuter
"""
import time
import json
import urllib.request
import urllib.error
import os
import sys

# ===== Configuration =====
THEHIVE_URL = os.environ.get('THEHIVE_URL', 'http://localhost:9000')
THEHIVE_API_KEY = os.environ.get('THEHIVE_API_KEY', 'ZZ4ZWdmbEu0k0dFkEsXgQ2tRzrYMRExw')
OLLAMA_URL = os.environ.get('OLLAMA_URL', 'http://localhost:11434/api/generate')
OLLAMA_MODEL = os.environ.get('OLLAMA_MODEL', 'tinyllama')
POLL_INTERVAL = int(os.environ.get('POLL_INTERVAL', '15'))

processed_alerts = set()

# ===== Prompts SOC structurés =====

PROMPT_SOC_N1_TRIAGE = """Tu es un analyste SOC de niveau 1 (Triage). Ton rôle est de faire le premier filtrage des alertes de sécurité.

ALERTE REÇUE :
- Titre : {title}
- Description : {description}
- Sévérité : {severity}

CONSIGNES STRICTES :
1. Détermine si cette alerte est un VRAI POSITIF ou un FAUX POSITIF
2. Évalue l'URGENCE sur une échelle : CRITIQUE / HAUTE / MOYENNE / BASSE
3. Classifie le TYPE D'ATTAQUE (ex: Scan réseau, Exploitation, DDoS, Malware, Phishing, etc.)

RÉPONDS UNIQUEMENT dans ce format structuré :
---
VERDICT: [VRAI_POSITIF ou FAUX_POSITIF]
URGENCE: [CRITIQUE/HAUTE/MOYENNE/BASSE]
TYPE_ATTAQUE: [catégorie]
JUSTIFICATION: [2-3 phrases maximum expliquant ton raisonnement]
---"""

PROMPT_SOC_N2_INVESTIGATION = """Tu es un analyste SOC de niveau 2 (Investigation approfondie). Une alerte a été classée comme VRAI POSITIF par le N1.

ALERTE :
- Titre : {title}
- Description : {description}
- Sévérité : {severity}
- Triage N1 : {n1_result}

CONSIGNES STRICTES :
1. Analyse l'IMPACT potentiel sur l'infrastructure
2. Identifie le PÉRIMÈTRE affecté (quels systèmes, quelles données)
3. Effectue une analyse RCA (Root Cause Analysis) structurée

RÉPONDS UNIQUEMENT dans ce format structuré :
---
IMPACT: [description de l'impact en 2-3 phrases]
PÉRIMÈTRE: [systèmes et données potentiellement affectés]
CAUSE_RACINE: [la cause racine identifiée]
CHAÎNE_ATTAQUE: [étape 1 → étape 2 → étape 3 de l'attaque]
RECOMMANDATIONS:
  - IMMÉDIAT: [action urgente à mener dans les minutes qui suivent]
  - COURT_TERME: [action à mener dans les 24-48h]
  - LONG_TERME: [mesure préventive pour éviter que ça se reproduise]
INDICATEURS_COMPROMISSION: [IP, hash, domaine, port à surveiller]
---"""


def get_new_alerts():
    """Récupère les alertes non traitées depuis TheHive."""
    try:
        query_data = {"query": [{"_name": "listAlert"}]}
        req = urllib.request.Request(f"{THEHIVE_URL}/api/v1/query", method='POST')
        req.add_header('Authorization', f'Bearer {THEHIVE_API_KEY}')
        req.add_header('Content-Type', 'application/json')
        response = urllib.request.urlopen(req, data=json.dumps(query_data).encode('utf-8'), timeout=30)
        alerts = json.loads(response.read())
        return alerts
    except Exception as e:
        print(f"⚠️ Erreur de connexion à TheHive: {e}")
        return []


def call_ollama(prompt):
    """Envoie un prompt au LLM Ollama et retourne la réponse."""
    data = {
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "stream": False
    }
    try:
        req = urllib.request.Request(OLLAMA_URL)
        req.add_header('Content-Type', 'application/json')
        response = urllib.request.urlopen(req, data=json.dumps(data).encode('utf-8'), timeout=300)
        res = json.loads(response.read())
        return res.get("response", "Analyse IA échouée.")
    except Exception as e:
        print(f"⚠️ Erreur Ollama: {e}")
        return None


def analyze_soc_n1(title, description, severity):
    """Phase 1 — Triage SOC N1 : Vrai positif ou faux positif ?"""
    prompt = PROMPT_SOC_N1_TRIAGE.format(
        title=title, description=description, severity=severity
    )
    return call_ollama(prompt)


def analyze_soc_n2(title, description, severity, n1_result):
    """Phase 2 — Investigation SOC N2 : Impact, RCA, recommandations."""
    prompt = PROMPT_SOC_N2_INVESTIGATION.format(
        title=title, description=description,
        severity=severity, n1_result=n1_result
    )
    return call_ollama(prompt)


def update_alert_with_analysis(alert_id, old_desc, n1_result, n2_result=None):
    """Met à jour l'alerte TheHive avec les résultats N1 et N2."""
    analysis = f"\n\n---\n### 🤖 Analyse IA SOC Automatisée\n"
    analysis += f"\n#### 📋 TRIAGE SOC N1 (Filtrage)\n```\n{n1_result}\n```\n"
    
    if n2_result:
        analysis += f"\n#### 🔍 INVESTIGATION SOC N2 (RCA)\n```\n{n2_result}\n```\n"
    
    analysis += f"\n> ⚠️ **Note** : Cette analyse est générée par IA ({OLLAMA_MODEL}). "
    analysis += "Les recommandations doivent être validées par un analyste humain avant toute action.\n"
    
    new_desc = old_desc + analysis
    data = {"description": new_desc}
    
    try:
        req = urllib.request.Request(f"{THEHIVE_URL}/api/v1/alert/{alert_id}", method='PATCH')
        req.add_header('Authorization', f'Bearer {THEHIVE_API_KEY}')
        req.add_header('Content-Type', 'application/json')
        urllib.request.urlopen(req, data=json.dumps(data).encode('utf-8'), timeout=30)
        print(f"✅ Alerte {alert_id} enrichie avec l'analyse SOC N1/N2 dans TheHive !")
    except Exception as e:
        print(f"❌ Erreur TheHive PATCH: {e}")


def process_alert(alert):
    """Pipeline complet de traitement d'une alerte."""
    alert_id = alert.get('_id')
    title = alert.get('title', 'Alerte inconnue')
    desc = alert.get('description', '')
    severity = alert.get('severity', 2)
    severity_labels = {1: 'BASSE', 2: 'MOYENNE', 3: 'HAUTE', 4: 'CRITIQUE'}
    severity_text = severity_labels.get(severity, 'INCONNUE')
    # Tronquer la description pour ne pas surcharger le LLM
    short_desc = desc[:500] if len(desc) > 500 else desc

    print(f"\n{'='*60}")
    print(f"🚨 Nouvelle alerte: {title}")
    print(f"   Sévérité: {severity_text} ({severity}/4)")
    print(f"{'='*60}")

    # Phase 1 : Triage SOC N1
    print(f"📋 [N1] Triage en cours... (modèle: {OLLAMA_MODEL})")
    n1_result = analyze_soc_n1(title, short_desc, severity_text)
    if not n1_result:
        print("❌ [N1] Échec de l'analyse. Passage à l'alerte suivante.")
        return False

    print(f"📋 [N1] Résultat du triage:")
    print(n1_result)

    # Phase 2 : Investigation SOC N2 (uniquement si VRAI_POSITIF détecté)
    n2_result = None
    if "VRAI_POSITIF" in n1_result.upper() or "VRAI POSITIF" in n1_result.upper():
        print(f"\n🔍 [N2] Alerte classée VRAI POSITIF → Investigation approfondie...")
        n2_result = analyze_soc_n2(title, short_desc, severity_text, n1_result)
        if n2_result:
            print(f"🔍 [N2] Résultat de l'investigation:")
            print(n2_result)
    else:
        print(f"ℹ️ [N1] Alerte classée FAUX POSITIF → Pas d'investigation N2.")

    # Phase 3 : Mise à jour TheHive
    update_alert_with_analysis(alert_id, desc, n1_result, n2_result)
    return True


def main():
    print(f"""
╔══════════════════════════════════════════════════╗
║          🤖 AI SOC Bot v2 — PFE SIEM            ║
║                                                  ║
║  Modèle IA    : {OLLAMA_MODEL:<31s} ║
║  TheHive      : {THEHIVE_URL:<31s} ║
║  Ollama       : {OLLAMA_URL:<31s} ║
║  Intervalle   : {str(POLL_INTERVAL) + 's':<31s} ║
║                                                  ║
║  Pipeline : N1 (Triage) → N2 (RCA) → TheHive    ║
╚══════════════════════════════════════════════════╝
    """)
    
    while True:
        try:
            alerts = get_new_alerts()
            for alert in alerts:
                alert_id = alert.get('_id')
                if not alert_id or alert_id in processed_alerts:
                    continue
                
                desc = alert.get('description', '')
                # Ne pas re-analyser les alertes déjà traitées par l'IA
                if "### 🤖 Analyse IA SOC" in desc:
                    processed_alerts.add(alert_id)
                    continue
                
                success = process_alert(alert)
                if success:
                    processed_alerts.add(alert_id)
                    
        except KeyboardInterrupt:
            print("\n🛑 AI SOC Bot arrêté proprement.")
            sys.exit(0)
        except Exception as e:
            print(f"⚠️ Erreur dans la boucle principale: {e}")
        
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
