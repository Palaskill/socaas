# Sprint 7 : L'Intelligence Artificielle Locale (LLM) dans le SOC

## 1. Introduction
L'objectif de ce Sprint ultime est de donner un "cerveau humain" à ton SIEM. Au lieu d'avoir un SOC passif où l'analyste doit déchiffrer chaque alerte, nous avons déployé un modèle de langage (LLM). L'IA agit comme un analyste SOC à deux niveaux :
- **SOC Niveau 1 (Triage)** : Filtrage automatique — déterminer si l'alerte est un VRAI POSITIF ou un FAUX POSITIF, évaluer l'urgence.
- **SOC Niveau 2 (Investigation RCA)** : Analyse approfondie des vrais positifs — identification de la cause racine, de la chaîne d'attaque, des recommandations correctives.

## 2. Le Défi Matériel : L'IA Sans GPU
Faire tourner de l'Intelligence Artificielle demande habituellement d'énormes serveurs avec des cartes graphiques (GPU). Comme notre laboratoire Minikube est contraint à 10Go de RAM partagée, nous avons dû adapter l'architecture :
- **Moteur d'inférence** : Ollama (optimisé pour s'exécuter sur processeurs standards - CPU).
- **Le Modèle ("Le Cerveau")** : `qwen2:1.5b` (~934 Mo). Ce modèle multilingue d'Alibaba (1.5 milliard de paramètres) gère bien le français et suit fidèlement les formats JSON imposés par les prompts, tout en restant exécutable sur CPU. Le pod Ollama est dimensionné à **2.2 Gi** de RAM pour héberger les tenseurs (~934 Mo) + le serveur Ollama + le cache KV.

> **Note historique (évolution du modèle, avril → mai 2026)** : la première version du bot utilisait `tinyllama` (1.1 B, 637 Mo), aux sorties parfois incohérentes ("Sévérité : BASSÉ", phrases hors-sujet). Étape intermédiaire avec `qwen2:0.5b` (352 Mo) : triage N1 correct mais capacités limitées. Choix final : **`qwen2:1.5b`** (934 Mo), pour un triage N1 plus fiable, avec Ollama bumpé de 900 Mi → **2.2 Gi**. `phi3:mini` a été écarté (OOM en inférence, cache KV 128k). Conséquence : l'enveloppe Minikube a été portée de 10 Go à **12 Go** (cf. `guide.md`).
>
> Pour basculer vers un modèle plus puissant en production (où la RAM n'est pas une contrainte), modifier la variable d'environnement `OLLAMA_MODEL` dans `k8s/ai-soc-bot-deployment.yaml` (`phi3:mini`, `llama3.2:3b`, `llama3-70b` sur GPU…).

## 3. Architecture du Pipeline IA SOC

```
┌──────────────────────────────────────────────────────────────┐
│            Pipeline d'Analyse IA SOC Automatisé              │
│                                                              │
│  Suricata → Wazuh → TheHive → AI SOC Bot → Ollama (LLM)     │
│                                    ↓                         │
│                              TheHive Update                  │
│                                                              │
│  ┌─────────────┐     ┌─────────────────┐     ┌──────────┐   │
│  │ Phase N1     │ ──→ │ Phase N2        │ ──→ │ Enrichi  │   │
│  │ TRIAGE       │     │ INVESTIGATION   │     │ TheHive  │   │
│  │              │     │ (si Vrai Positif│     │          │   │
│  │ Vrai/Faux    │     │  uniquement)    │     │ RCA +    │   │
│  │ Positif ?    │     │                 │     │ Recos    │   │
│  │ Urgence ?    │     │ Impact          │     │          │   │
│  │ Type ?       │     │ Cause racine    │     │          │   │
│  └─────────────┘     │ Chaîne attaque  │     └──────────┘   │
│                       │ Recommandations │                    │
│                       └─────────────────┘                    │
└──────────────────────────────────────────────────────────────┘
```

> **Précision sur le schéma** : la **Phase N1** (Triage) est le seul appel au LLM Ollama. La **Phase N2** (Investigation/RCA) est **déterministe** — construite par un moteur de playbooks, sans second appel LLM (cf. § C ci-dessous).

## 4. Mise en Œuvre
Le déploiement est séparé en trois blocs distincts :

### A. Le Serveur IA (Kubernetes — namespace `soc-tools`)
Le manifest `ollama-deployment.yaml` instancie un Pod exécutant l'API Ollama dans le cluster, avec une limite mémoire de 2.2 Gi calibrée pour héberger `qwen2:1.5b` sans crasher le SIEM. Au démarrage, il télécharge automatiquement `qwen2:1.5b`.

```bash
kubectl apply -f k8s/ollama-deployment.yaml
```

### B. Le Bot Analytique SOC (Pod Kubernetes)
**Amélioration majeure** : Le bot tourne maintenant en tant que **pod Kubernetes** au lieu d'être exécuté en local. Cela apporte :
- **Auto-healing** : Si le bot crash, K8s le relance automatiquement
- **Communication K8s native** : Résolution DNS interne (`http://thehive:9000`, `http://ollama:11434`)
- **Logs centralisés** : `kubectl logs -l app=ai-soc-bot -n soc-tools`

Le script Python est injecté via un **ConfigMap** (pas besoin de construire une image Docker custom — méthode POC élégante).

```bash
kubectl apply -f k8s/ai-soc-bot-deployment.yaml
```

### C. Triage N1 (LLM) et Investigation N2 (déterministe)

**Deux mécanismes distincts, et c'est un choix d'ingénierie assumé :**

- **N1 (Triage) — produit par le LLM** (`qwen2:1.5b`, mode `format=json` d'Ollama). Le bot valide chaque champ contre un schéma ; en cas d'échec, jusqu'à 2 retries, puis bascule sur un **fallback heuristique déterministe** pour ne jamais polluer TheHive avec une sortie invalide.
- **N2 (Investigation/RCA) — NON généré par le LLM.** Un petit modèle sur CPU (`qwen2:0.5b`/`1.5b`) ne produit pas de RCA *free-form* fiable : il recopie l'exemple du prompt ou répète des placeholders. Le N2 est donc **construit de façon déterministe** (fonction `build_n2_templated`) à partir d'éléments réels : verdict/urgence/type issus du N1, contexte de la knowledge base Suricata, et observables (IPs/hashes/domaines) extraits de l'alerte. Les recommandations proviennent d'un **catalogue de playbooks par type d'attaque**. C'est l'approche standard des SOAR de production : un playbook factuel plutôt qu'une hallucination de modèle.

#### Prompt SOC N1 (Triage) — Schéma JSON :
```json
{
  "verdict": "VRAI_POSITIF" ou "FAUX_POSITIF",
  "urgence": "CRITIQUE" / "HAUTE" / "MOYENNE" / "BASSE",
  "type_attaque": "Scan_reseau" / "Exploitation" / "Brute_force" / "Reconnaissance" / "DDoS" / "Malware" / "Anomalie" / "Faux_positif_connu",
  "mitre_technique": "Txxxx (ex: T1046, T1110)",
  "justification": "2-3 phrases en français"
}
```

#### Sortie SOC N2 (Investigation RCA) — structure produite de façon DÉTERMINISTE (ce n'est pas un prompt LLM) :
```json
{
  "impact": "1-2 phrases",
  "perimetre": "systèmes/données affectés",
  "cause_racine": "cause identifiée",
  "chaine_attaque": ["étape 1", "étape 2", "étape 3"],
  "recommandations": {
    "immediat": "action urgente (minutes)",
    "court_terme": "action 24-48h",
    "long_terme": "mesure structurelle"
  },
  "iocs": ["IPs / hashes / domaines"],
  "mitre_technique": "Txxxx",
  "confiance": "HAUTE" / "MOYENNE" / "BASSE"
}
```

#### Améliorations annexes (v3) :
- **Knowledge base Suricata** : un dictionnaire interne (~10 entrées) injecte un *contexte* dans le prompt N1 pour les signatures les plus courantes (`STREAM excessive retransmissions`, `TLS invalid SSLv2 header`, `EternalBlue`, `brute force`, etc.). Le LLM raisonne ainsi sur du sens, pas juste sur un titre.
- **Floor de sévérité déterministe** : si la sévérité Wazuh est élevée (level ≥ 7) ou si la KB suggère un minimum (`urgence_min`), le bot **élève** automatiquement l'urgence retournée par le LLM. Le LLM ne peut pas downgrader une alerte critique.
- **Déduplication 5 min** : le bot calcule un hash `(titre + IP source)` et ignore les duplicats dans une fenêtre glissante. Un scan Nmap qui produit 11 alertes identiques n'est analysé qu'une seule fois.
- **Extraction d'observables** : regex sur IPs publiques (filtre les ranges K8s privés), hashes SHA/MD5, domaines. Affichés en section dédiée dans TheHive ; prêts pour réinjection ultérieure dans Cortex.
- **Mapping MITRE ATT&CK** : chaque alerte se voit attribuer une technique (`T1046` reconnaissance réseau, `T1110` brute force, `T1210` exploit, etc.) — soit via la KB, soit demandé au LLM.

**Logique de décision** : le N2 n'est construit **que si** le N1 classifie l'alerte comme `VRAI_POSITIF` **et** que ce n'est pas un duplicat. Les faux positifs et duplicats reçoivent uniquement l'enrichissement N1. Comme le N2 est déterministe (aucun appel LLM), il est quasi instantané : **le seul coût LLM du pipeline est celui du triage N1** — détail important pour la résilience sous flood (cf. `08_integration_finale_rapport.md` § A.4).

## 5. Est-ce viable en production ?
Oui et Non. 
- *Techniquement* : L'utilisation exclusive du CPU hôte rend le traitement relativement lent (~2-5 minutes par alerte). Dans un vrai SOC traitant 500 alertes par minute, la latence s'effondrerait.
- *Philosophiquement* : Absolument **Oui**. La structure Kubernetes que nous avons construite est fondamentalement flexible (*Scalable*). Il suffirait de rattacher des serveurs NVIDIA (GPU nodes) à notre cluster K8s et de changer la valeur `qwen2:1.5b` par `llama3-70b` dans `ai-soc-bot-deployment.yaml` (env `OLLAMA_MODEL`) pour faire passer cette infrastructure à un niveau de détection bancaire professionnel. Sur un modèle plus capable, le N2 pourrait redevenir LLM-généré ; sur CPU léger, le playbook déterministe reste le choix fiable.

## 6. Comment tester (Démonstration PFE)

### 6.1 Vérifier que tous les pods sont Running
```bash
kubectl get pods -n soc-tools
# Sortie attendue : ollama, thehive, cortex, ai-soc-bot tous en Running 1/1
```

### 6.2 Suivre les logs du bot en temps réel
```bash
kubectl logs -l app=ai-soc-bot -n soc-tools -f
# Tu verras le pipeline N1 → N2 → TheHive PATCH en action
```

### 6.3 Déclencher une attaque
```bash
sudo nmap -sS -A 10.244.0.0/16
```

### 6.4 Observer le résultat dans TheHive
```bash
kubectl port-forward svc/thehive -n soc-tools 9000:9000
```
Ouvre `http://localhost:9000` → les alertes enrichies par l'IA apparaîtront avec les sections :
- `📋 TRIAGE SOC N1` : Verdict, urgence, type d'attaque
- `🔍 INVESTIGATION SOC N2 (RCA)` : Impact, cause racine, chaîne d'attaque, recommandations

## 7. Fichiers de Référence
- `k8s/ollama-deployment.yaml` : Deployment Ollama + Service
- `k8s/ai-soc-bot-deployment.yaml` : ConfigMap (script Python) + Deployment bot K8s
- `k8s/ai-soc-bot.py` : Version locale du script (pour debug)
