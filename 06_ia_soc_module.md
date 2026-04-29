# Sprint 7 : L'Intelligence Artificielle Locale (LLM) dans le SOC

## 1. Introduction
L'objectif de ce Sprint ultime est de donner un "cerveau humain" à ton SIEM. Au lieu d'avoir un SOC passif où l'analyste doit déchiffrer chaque alerte, nous avons déployé un modèle de langage (LLM). L'IA agit comme un analyste SOC à deux niveaux :
- **SOC Niveau 1 (Triage)** : Filtrage automatique — déterminer si l'alerte est un VRAI POSITIF ou un FAUX POSITIF, évaluer l'urgence.
- **SOC Niveau 2 (Investigation RCA)** : Analyse approfondie des vrais positifs — identification de la cause racine, de la chaîne d'attaque, des recommandations correctives.

## 2. Le Défi Matériel : L'IA Sans GPU
Faire tourner de l'Intelligence Artificielle demande habituellement d'énormes serveurs avec des cartes graphiques (GPU). Comme notre laboratoire Minikube est contraint à 10Go de RAM partagée, nous avons dû adapter l'architecture :
- **Moteur d'inférence** : Ollama (optimisé pour s'exécuter sur processeurs standards - CPU).
- **Le Modèle ("Le Cerveau")** : `tinyllama`. Ce modèle d'IA est ultra-léger (prend moins de 1Go de RAM). Bien que ses capacités soient plus modestes qu'un ChatGPT, il est extrêmement efficace pour la démonstration d'automatisation et de compréhension de contexte cyber (PoC).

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

## 4. Mise en Œuvre
Le déploiement est séparé en trois blocs distincts :

### A. Le Serveur IA (Kubernetes — namespace `soc-tools`)
Le manifest `ollama-deployment.yaml` instancie un Pod exécutant l'API Ollama dans le cluster, tout en veillant à limiter drastiquement sa consommation mémoire pour ne pas crasher le SIEM. Au démarrage, il télécharge automatiquement `tinyllama`.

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

### C. Les Prompts Structurés : SOC N1 vs SOC N2

#### Prompt SOC N1 (Triage) — Format de sortie :
```
VERDICT: [VRAI_POSITIF ou FAUX_POSITIF]
URGENCE: [CRITIQUE/HAUTE/MOYENNE/BASSE]
TYPE_ATTAQUE: [catégorie d'attaque]
JUSTIFICATION: [2-3 phrases de raisonnement]
```

#### Prompt SOC N2 (Investigation RCA) — Format de sortie :
```
IMPACT: [description de l'impact sur l'infrastructure]
CAUSE_RACINE: [cause racine identifiée]
CHAÎNE_ATTAQUE: [étape 1 → étape 2 → étape 3]
RECOMMANDATIONS:
  - IMMÉDIAT: [action urgente dans les minutes]
  - COURT_TERME: [action sous 24-48h]
  - LONG_TERME: [mesure préventive structurelle]
```

**Logique de décision** : Le N2 ne s'exécute **que si** le N1 classifie l'alerte comme `VRAI_POSITIF`. Les faux positifs reçoivent uniquement le triage N1 (économie de ressources CPU).

## 5. Est-ce viable en production ?
Oui et Non. 
- *Techniquement* : L'utilisation exclusive du CPU hôte rend le traitement relativement lent (~2-5 minutes par alerte). Dans un vrai SOC traitant 500 alertes par minute, la latence s'effondrerait.
- *Philosophiquement* : Absolument **Oui**. La structure Kubernetes que nous avons construite est fondamentalement flexible (*Scalable*). Il suffirait de rattacher des serveurs NVIDIA (GPU nodes) à notre cluster K8s et de changer le mot `tinyllama` par `llama3-70b` dans un seul fichier YAML pour faire passer cette infrastructure à un niveau de détection bancaire professionnel.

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
