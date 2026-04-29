# 🛡️ Guide Complet — PFE SIEM Cloud-Native

> **Auteur** : Firas  
> **Sujet** : Déploiement réparti et résilient de Wazuh dans un environnement Cloud-Native  
> **Date** : Avril 2026

---

## 📖 Table des Matières

1. [C'est quoi ce projet ?](#1-cest-quoi-ce-projet-)
2. [L'architecture — Le Grand Schéma](#2-larchitecture--le-grand-schéma)
3. [Arborescence du projet — Chaque fichier expliqué](#3-arborescence-du-projet--chaque-fichier-expliqué)
4. [Étape par étape — De zéro à la démonstration](#4-étape-par-étape--de-zéro-à-la-démonstration)
5. [Le scénario complet — Simuler une attaque](#5-le-scénario-complet--simuler-une-attaque)
6. [Commandes utiles au quotidien](#6-commandes-utiles-au-quotidien)
7. [Dépannage — Quand ça ne marche pas](#7-dépannage--quand-ça-ne-marche-pas)
8. [Glossaire](#8-glossaire)

---

# 1. C'est quoi ce projet ?

## En une phrase
On a construit un **centre de surveillance de cybersécurité complet** (SOC) qui tourne dans des conteneurs Kubernetes, avec une IA qui analyse automatiquement les alertes.

## L'analogie de l'hôpital
Imagine un hôpital :

| Rôle à l'hôpital | Équivalent dans notre projet |
|---|---|
| Les **caméras de surveillance** | **Suricata** — surveille tout le trafic réseau |
| Le **bureau des admissions** | **Wazuh Manager** — reçoit et trie toutes les alertes |
| Les **dossiers patients** | **Wazuh Indexer** — stocke tous les logs dans une base de données |
| L'**écran de contrôle** | **Wazuh Dashboard** — interface web pour visualiser |
| Le **médecin urgentiste** | **TheHive** — ouvre un dossier pour chaque incident |
| Le **laboratoire d'analyses** | **Cortex** — analyse les prélèvements (IP, fichiers suspects) |
| L'**interne de garde** | **AI SOC Bot** — fait le premier tri automatiquement avec l'IA |
| L'**immeuble de l'hôpital** | **Kubernetes** — gère tous les services, les redémarre s'ils crashent |

## Qu'est-ce que le projet prouve ?
1. Qu'on peut déployer un SIEM **distribué** (chaque composant est indépendant)
2. Qu'il est **résilient** (si un composant crash, K8s le relance)
3. Qu'on peut l'**automatiser avec l'IA** (analyse SOC N1/N2 sans humain)
4. Qu'on peut le **reproduire pour n'importe quel client** (script multi-tenant)

---

# 2. L'architecture — Le Grand Schéma

```
┌─────────────────────────────────────────────────────────────────┐
│                    CLUSTER KUBERNETES (Minikube)                 │
│                    10 Go RAM / 4 CPUs                           │
│                                                                 │
│  ┌─ Namespace: wazuh ──────────────────────────────────────┐    │
│  │                                                          │    │
│  │  🔍 Suricata (DaemonSet)                                │    │
│  │     Surveille le trafic réseau                           │    │
│  │     Écrit dans /var/log/suricata/eve.json                │    │
│  │          │                                               │    │
│  │          ▼                                               │    │
│  │  📡 Wazuh Manager (StatefulSet)                         │    │
│  │     Reçoit les alertes Suricata + système                │    │
│  │     Lance le script custom-w2thive.py ──────────────┐    │    │
│  │          │                                          │    │    │
│  │          ▼                                          │    │    │
│  │  💾 Wazuh Indexer (StatefulSet)                     │    │    │
│  │     Stocke les logs (OpenSearch)                    │    │    │
│  │          │                                          │    │    │
│  │          ▼                                          │    │    │
│  │  🖥️ Wazuh Dashboard (Deployment)                    │    │    │
│  │     Interface web de visualisation                   │    │    │
│  │                                                     │    │    │
│  └─────────────────────────────────────────────────────┘    │    │
│                                                             │    │
│  ┌─ Namespace: soc-tools ──────────────────────────────┐    │    │
│  │                                                      │ ◄──┘   │
│  │  📋 TheHive (Deployment)                            │         │
│  │     Gestion de cas / incidents                       │         │
│  │     Reçoit les alertes de Wazuh via API              │         │
│  │          │                  │                        │         │
│  │          ▼                  ▼                        │         │
│  │  🔬 Cortex             🗄️ Cassandra + ES + MinIO    │         │
│  │  Analyse des           Bases de données TheHive      │         │
│  │  observables                                         │         │
│  │                                                      │         │
│  │  🤖 AI SOC Bot (Deployment)                         │         │
│  │     Lit les alertes TheHive toutes les 15s            │         │
│  │          │                                           │         │
│  │          ▼                                           │         │
│  │  🧠 Ollama / TinyLlama (Deployment)                 │         │
│  │     Modèle IA qui analyse les alertes                │         │
│  │     Phase N1: Triage (Vrai/Faux positif)             │         │
│  │     Phase N2: Investigation RCA (si Vrai Positif)    │         │
│  │          │                                           │         │
│  │          ▼                                           │         │
│  │     Retour vers TheHive (PATCH de l'alerte)          │         │
│  │                                                      │         │
│  └──────────────────────────────────────────────────────┘         │
│                                                                   │
│  🔐 Sécurité transversale :                                      │
│     • RBAC (3 ServiceAccounts, 3 Roles, 3 RoleBindings)          │
│     • NetworkPolicies (9 règles Zero Trust)                       │
│     • Chaque namespace isolé par défaut (deny-all)                │
│                                                                   │
└───────────────────────────────────────────────────────────────────┘
```

### Le flux de données en 6 étapes

```
[ATTAQUE] → Suricata → Wazuh → TheHive → Bot IA → Ollama → TheHive (enrichi)
```

| Étape | Qui ? | Fait quoi ? |
|---|---|---|
| 1 | **Attaquant** | Lance un scan réseau (ex: `nmap`) |
| 2 | **Suricata** | Détecte le scan, écrit l'alerte dans `eve.json` |
| 3 | **Wazuh** | Lit `eve.json`, crée une alerte Wazuh, appelle `custom-w2thive.py` |
| 4 | **TheHive** | Reçoit l'alerte via API, crée un dossier |
| 5 | **AI SOC Bot** | Détecte la nouvelle alerte, demande à Ollama de l'analyser |
| 6 | **Ollama** | Analyse N1 (triage) puis N2 (investigation) si nécessaire |
| 7 | **TheHive** | L'alerte est mise à jour avec l'analyse IA |

---

# 3. Arborescence du projet — Chaque fichier expliqué

```
PFE/
│
├── 📄 00_architecture_et_contexte.md    ← Sprint 0 : Le "pourquoi" du projet
├── 📄 01_kubernetes_infrastructure.md   ← Sprint 1 : Comment on a monté le cluster K8s
├── 📄 02_wazuh_deployment.md            ← Sprint 2 : Comment on a déployé Wazuh
├── 📄 03_autoscaling_autohealing.md     ← Sprint 3 : Comment K8s auto-répare les pods
├── 📄 04_suricata_integration.md        ← Sprint 4 : Comment Suricata surveille le réseau
├── 📄 05_thehive_cortex.md              ← Sprint 5 : TheHive + Cortex (SOAR)
├── 📄 05b_dashboard_reporting_bonus.md  ← Bonus  : Dashboard et reporting
├── 📄 06_ia_soc_module.md               ← Sprint 6 : Le module IA (N1/N2, RCA)
├── 📄 07_dedicated_deployment_script.md ← Sprint 7 : Script multi-tenant
├── 📄 08_integration_finale_rapport.md  ← Sprint 8 : Tests E2E + plan de rapport
├── 📄 guide.md                          ← CE FICHIER (guide complet)
│
├── 📁 k8s/                             ← Tous les fichiers Kubernetes créés par nous
│   ├── 🔐 rbac-policies.yaml           ← Les "badges d'accès" (qui peut faire quoi)
│   ├── 🔒 network-policies.yaml        ← Les "murs pare-feu" entre namespaces
│   ├── 🔬 cortex-deployment.yaml       ← Déploiement Cortex (analyse threat intel)
│   ├── 🧠 ollama-deployment.yaml       ← Déploiement Ollama (moteur IA)
│   ├── 🤖 ai-soc-bot-deployment.yaml   ← Bot IA SOC (ConfigMap + Deployment)
│   ├── 🐍 ai-soc-bot.py               ← Script Python du bot (version locale)
│   ├── 🐍 custom-w2thive.py            ← Pont Wazuh → TheHive (traducteur d'alertes)
│   ├── 🐚 custom-w2thive               ← Wrapper shell du pont ci-dessus
│   ├── ⚙️ thehive-values.yaml          ← Configuration Helm de TheHive (RAM bridée)
│   └── 🚀 deploy-tenant.sh             ← Script magique multi-tenant (~600 lignes)
│
└── 📁 wazuh-kubernetes/                ← Le dépôt officiel Wazuh pour Kubernetes
    └── 📁 wazuh/
        ├── 📄 kustomization.yml         ← Le fichier qui dit "déploie tout ça ensemble"
        ├── 📁 base/                     ← Namespace wazuh
        ├── 📁 certs/                    ← Certificats TLS (auto-générés)
        ├── 📁 secrets/                  ← Mots de passe (API, Dashboard, Indexer)
        ├── 📁 wazuh_managers/           ← StatefulSet du Manager + configs
        ├── 📁 indexer_stack/            ← Indexer + Dashboard (OpenSearch)
        └── 📄 suricata-daemonset.yaml   ← DaemonSet Suricata
```

### Explication de chaque fichier K8s important

#### 🔐 `rbac-policies.yaml` — Les Badges d'Accès
```
Imagine un bureau avec 3 étages. Chaque employé a un badge
qui ne lui permet d'accéder qu'à SON étage.

Ce fichier crée :
• wazuh-sa       → badge pour le namespace "wazuh"
• soc-tools-sa   → badge pour le namespace "soc-tools"  
• ai-module-sa   → badge pour le namespace "ai-module"

Chaque badge ne peut que LIRE les pods/services de son namespace.
Personne ne peut supprimer ou modifier quoi que ce soit.
→ C'est le "moindre privilège" (principle of least privilege).
```

#### 🔒 `network-policies.yaml` — Les Murs Pare-Feu
```
Par défaut, AUCUN pod ne peut parler à un autre pod.
C'est le "Zero Trust" (ne fais confiance à personne).

Ensuite on ouvre UNIQUEMENT les portes nécessaires :
• wazuh → peut envoyer des alertes vers TheHive (port 9000)
• soc-tools → peut interroger l'API Wazuh (port 55000)  
• ai-module → peut parler aux outils SOC

9 règles au total, 3 par namespace.
```

#### 🐍 `custom-w2thive.py` — Le Traducteur
```
Wazuh parle un langage. TheHive parle un autre langage.
Ce script Python fait la traduction :

1. Wazuh l'appelle en lui passant un fichier JSON (l'alerte)
2. Le script lit l'alerte et la transforme au format TheHive
3. Il envoie le résultat à TheHive via son API REST
4. TheHive crée un dossier d'incident

C'est comme un interprète entre un médecin français
et un patient anglais.
```

#### 🤖 `ai-soc-bot-deployment.yaml` — Le Cerveau IA
```
Ce fichier fait DEUX choses :

1. Un ConfigMap : injecte le script Python dans le pod
   (comme copier un fichier sur une clé USB)

2. Un Deployment : lance le pod qui exécute le script
   - Image : python:3.11-slim (légère)
   - Communique avec TheHive (http://thehive:9000)
   - Communique avec Ollama (http://ollama:11434)
   - Tourne en boucle infinie (toutes les 15 secondes)
```

#### 🚀 `deploy-tenant.sh` — Le Script Magique
```
Ce script automatise le déploiement d'une COPIE COMPLÈTE 
de toute la plateforme pour un nouveau client.

Une seule commande :
  ./deploy-tenant.sh --tenant-name banque-xyz

Et il crée automatiquement :
  • 1 namespace isolé (tenant-banque-xyz)
  • 1 ServiceAccount + RBAC
  • 2 NetworkPolicies (Zero Trust)
  • Wazuh Manager + Indexer + Dashboard
  • Suricata IDS
  • TheHive + Cassandra + Elasticsearch
  • Cortex
  • Ollama + AI SOC Bot
  • HPA (auto-scaling)

= 26 ressources Kubernetes en 1 seule commande !
```

---

# 4. Étape par étape — De zéro à la démonstration

## Étape 0 : Prérequis (à faire UNE SEULE FOIS)

```bash
# Vérifier que Minikube est installé
minikube version
# Sortie attendue : minikube version: v1.38.1

# Vérifier que kubectl est installé
kubectl version --client
# Sortie attendue : Client Version: v1.35.x

# Vérifier que Helm est installé
helm version
# Sortie attendue : version.BuildInfo{Version:"v3.x.x"}
```

## Étape 1 : Démarrer le cluster Kubernetes

```bash
# Créer/démarrer le cluster Minikube avec 10 Go de RAM et 4 CPUs
minikube start -p pfe-wazuh --memory=10240 --cpus=4

# POURQUOI ces paramètres ?
# • 10240 Mo de RAM = 10 Go (le minimum pour faire tourner toute la stack)
# • 4 CPUs = 4 cœurs (Cassandra et Elasticsearch sont gourmands)
# • -p pfe-wazuh = nom du profil (pour ne pas mélanger avec d'autres clusters)
```

**Vérification :**
```bash
kubectl get nodes
# Sortie attendue :
# NAME        STATUS   ROLES           AGE   VERSION
# pfe-wazuh   Ready    control-plane   ...   v1.35.1
```

## Étape 2 : Déployer Wazuh (le SIEM)

```bash
# Aller dans le répertoire du projet
# Générer les certificats TLS (nécessaire pour la sécurité interne Wazuh)
cd wazuh-kubernetes/wazuh/certs
./generate_certs.sh

# Revenir à la racine et déployer Wazuh avec Kustomize
cd ../..
kubectl apply -k wazuh/

# POURQUOI kubectl apply -k ?
# • "-k" = Kustomize = lit le fichier kustomization.yml
# • Ce fichier dit : "déploie le namespace, les secrets, les certificats,
#   le manager, l'indexer, le dashboard, et Suricata, le tout dans le
#   namespace 'wazuh'"
```

**Vérification (attendre 3-5 minutes) :**
```bash
kubectl get pods -n wazuh
# Sortie attendue :
# NAME                               READY   STATUS    AGE
# suricata-xxxxx                     1/1     Running   ...
# wazuh-dashboard-xxxxx              1/1     Running   ...
# wazuh-indexer-0                    1/1     Running   ...
# wazuh-manager-master-0             1/1     Running   ...
```

## Étape 3 : Déployer TheHive (la gestion de cas)

```bash
# Ajouter le dépôt Helm de TheHive
helm repo add thehive https://thehive-project.github.io/helm-charts
helm repo update

# Créer le namespace soc-tools
kubectl create namespace soc-tools

# Déployer TheHive avec notre fichier de configuration POC
helm install thehive thehive/thehive -n soc-tools -f k8s/thehive-values.yaml

# POURQUOI un fichier thehive-values.yaml personnalisé ?
# • TheHive veut normalement 8-16 Go de RAM rien que pour lui
# • On a BRIDÉ Cassandra à 1.5 Go, Elasticsearch à 1 Go, TheHive à 1 Go
# • Sans ça, tout le cluster crasherait (on a que 10 Go au total)
```

**Vérification (attendre 5-10 minutes, Cassandra est lent) :**
```bash
kubectl get pods -n soc-tools
# Sortie attendue :
# NAME                             READY   STATUS    AGE
# thehive-xxxxx                    1/1     Running   ...
# thehive-cassandra-0              1/1     Running   ...
# thehive-elasticsearch-master-0   1/1     Running   ...
# thehive-minio-xxxxx              1/1     Running   ...
```

## Étape 4 : Configurer le pont Wazuh → TheHive

```bash
# 4a. Copier le script de traduction dans le pod Wazuh Manager
kubectl cp k8s/custom-w2thive.py \
  wazuh/wazuh-manager-master-0:/var/ossec/integrations/custom-w2thive.py

kubectl cp k8s/custom-w2thive \
  wazuh/wazuh-manager-master-0:/var/ossec/integrations/custom-w2thive

# Rendre le script exécutable
kubectl exec wazuh-manager-master-0 -n wazuh -- \
  chmod 750 /var/ossec/integrations/custom-w2thive.py \
             /var/ossec/integrations/custom-w2thive

kubectl exec wazuh-manager-master-0 -n wazuh -- \
  chown root:wazuh /var/ossec/integrations/custom-w2thive.py \
                   /var/ossec/integrations/custom-w2thive

# POURQUOI on copie dans /var/ossec/integrations/ ?
# C'est le dossier où Wazuh cherche ses scripts d'intégration.
# Quand une alerte de niveau ≥ 3 arrive, Wazuh appelle automatiquement
# ce script en lui passant l'alerte en JSON.

# 4b. Configurer Wazuh pour appeler le script
# Il faut ajouter cette section dans /var/ossec/etc/ossec.conf
# du pod wazuh-manager-master-0 :
#
#   <integration>
#     <name>custom-w2thive</name>
#     <hook_url>http://thehive.soc-tools.svc.cluster.local:9000</hook_url>
#     <api_key>TON_API_KEY_THEHIVE</api_key>
#     <level>3</level>
#     <alert_format>json</alert_format>
#   </integration>
#
# COMMENT obtenir l'API Key TheHive ?
# → Se connecter à TheHive (voir Étape 9), créer un utilisateur bot,
#   et copier son API Key.
```

## Étape 5 : Appliquer la sécurité (RBAC + NetworkPolicies)

```bash
# Appliquer les "badges d'accès" (RBAC)
kubectl apply -f k8s/rbac-policies.yaml

# POURQUOI ?
# Sans ça, n'importe quel pod peut faire n'importe quoi
# dans le cluster. Avec le RBAC, chaque pod ne peut
# que LIRE les ressources de SON namespace.

# Appliquer les "murs pare-feu" (NetworkPolicies)
kubectl apply -f k8s/network-policies.yaml

# POURQUOI ?
# Sans ça, n'importe quel pod peut parler à n'importe
# quel autre pod. Avec les NetworkPolicies, on bloque
# TOUT par défaut puis on ouvre UNIQUEMENT les flux
# nécessaires (Zero Trust).
```

**Vérification :**
```bash
# Vérifier les RBAC
kubectl get sa,roles,rolebindings -n wazuh
# → wazuh-sa, wazuh-role, wazuh-binding

# Vérifier les NetworkPolicies (9 au total)
kubectl get networkpolicies -A
# → 3 par namespace (wazuh, soc-tools, ai-module)
```

## Étape 6 : Déployer Cortex (analyse d'indicateurs)

```bash
kubectl apply -f k8s/cortex-deployment.yaml

# POURQUOI ?
# Cortex est le "laboratoire" de TheHive. Il peut analyser :
# - Une IP suspecte (est-elle dans une blacklist ?)
# - Un hash de fichier (est-ce un virus connu ?)
# - Une URL (est-ce du phishing ?)
#
# Dans notre POC, Cortex partage l'Elasticsearch de TheHive
# pour économiser ~1 Go de RAM.
```

**Vérification :**
```bash
kubectl get pods -n soc-tools -l app=cortex
# → cortex-xxxxx   1/1   Running

# Tester l'API
kubectl port-forward svc/cortex -n soc-tools 9001:9001 &
curl http://localhost:9001/api/status
# → {"versions":{"Cortex":"3.1.7-1",...},"status":"OK"} ✅
```

## Étape 7 : Déployer Ollama + le Bot IA SOC

```bash
# 7a. Déployer Ollama (le moteur d'intelligence artificielle)
kubectl apply -f k8s/ollama-deployment.yaml

# POURQUOI ?
# Ollama est un serveur qui fait tourner des modèles IA (LLM).
# Au démarrage, il télécharge automatiquement "tinyllama" (637 Mo),
# un petit modèle capable de comprendre et analyser du texte.
# C'est l'équivalent d'un mini-ChatGPT qui tourne EN LOCAL,
# sans envoyer aucune donnée sur Internet.

# 7b. Déployer le Bot IA SOC (le cerveau analytique)
kubectl apply -f k8s/ai-soc-bot-deployment.yaml

# POURQUOI ?
# Ce bot Python tourne en boucle. Toutes les 15 secondes :
# 1. Il interroge TheHive : "Y a-t-il de nouvelles alertes ?"
# 2. S'il en trouve une → il demande à Ollama de l'analyser
# 3. PHASE N1 (Triage) : "Est-ce un vrai positif ou un faux positif ?"
# 4. PHASE N2 (Investigation) : Si c'est un vrai positif,
#    "Quelle est la cause racine ? Quel est l'impact ?"
# 5. Il met à jour l'alerte dans TheHive avec l'analyse IA
```

**Vérification :**
```bash
# Vérifier que tout tourne
kubectl get pods -n soc-tools
# → ollama-xxxxx       1/1   Running
# → ai-soc-bot-xxxxx   1/1   Running

# Suivre les logs du bot en temps réel
kubectl logs -l app=ai-soc-bot -n soc-tools -f
# → 🤖 AI SOC Bot v2 | TheHive=http://thehive:9000 | Model=tinyllama
# → 🚨 Suricata: Alert - ...
# → 📋 N1: ...
# → ✅ Alerte enrichie !
```

## Étape 8 : Vérifier que TOUT fonctionne

```bash
# Commande unique pour tout vérifier d'un coup
kubectl get pods -A | grep -v kube-system

# Sortie attendue (11 pods, tous en Running 1/1) :
# soc-tools     ai-soc-bot-xxxxx          1/1   Running
# soc-tools     cortex-xxxxx              1/1   Running
# soc-tools     ollama-xxxxx              1/1   Running
# soc-tools     thehive-xxxxx             1/1   Running
# soc-tools     thehive-cassandra-0       1/1   Running
# soc-tools     thehive-elasticsearch-0   1/1   Running
# soc-tools     thehive-minio-xxxxx       1/1   Running
# wazuh         suricata-xxxxx            1/1   Running
# wazuh         wazuh-dashboard-xxxxx     1/1   Running
# wazuh         wazuh-indexer-0           1/1   Running
# wazuh         wazuh-manager-master-0    1/1   Running
```

## Étape 9 : Accéder aux interfaces web

```bash
# Ouvrir le Dashboard Wazuh (dans un terminal séparé)
kubectl port-forward svc/dashboard -n wazuh 5601:5601
# → Navigateur : https://localhost:5601
# → Login : admin / SecretPassword (ou selon ta config)

# Ouvrir TheHive (dans un autre terminal)
kubectl port-forward svc/thehive -n soc-tools 9000:9000
# → Navigateur : http://localhost:9000
# → Login : admin@thehive.local / secret (premier login)

# Ouvrir Cortex (dans un autre terminal)
kubectl port-forward svc/cortex -n soc-tools 9001:9001
# → Navigateur : http://localhost:9001
# → Premier accès : Créer le compte admin
```

---

# 5. Le scénario complet — Simuler une attaque

## 📍 Scénario : Un pirate scanne ton réseau

C'est le scénario que tu peux montrer à ton encadrant en direct.

### Étape 1 : Vérifie que tout est Running
```bash
kubectl get pods -A | grep -v kube-system | grep -c "Running"
# → Doit afficher 11 (ou le nombre de tes pods)
```

### Étape 2 : Ouvre les logs du bot IA en temps réel
```bash
# Terminal 1 : Suivre le bot IA
kubectl logs -l app=ai-soc-bot -n soc-tools -f
```

### Étape 3 : Ouvre TheHive pour voir les alertes
```bash
# Terminal 2 : Port-forward TheHive
kubectl port-forward svc/thehive -n soc-tools 9000:9000
# → Ouvre http://localhost:9000 dans le navigateur
```

### Étape 4 : Lance l'attaque simulée
```bash
# Terminal 3 : Scan réseau agressif
sudo nmap -sS -A 10.244.0.0/16

# EXPLICATION :
# • nmap = outil de scan réseau (utilisé par les hackers ET les auditeurs)
# • -sS = SYN scan (scan furtif)
# • -A = détection d'OS + services + scripts
# • 10.244.0.0/16 = le réseau interne du cluster K8s
```

### Étape 5 : Observe la magie

**Dans le Terminal 1 (logs du bot) tu verras :**
```
🚨 Suricata: Alert - SURICATA STREAM excessive retransmissions (Sévérité: BASSE)
📋 N1: VERDICT: VRAI_POSITIF / URGENCE: BASSE / TYPE: Scan réseau...
🔍 → Investigation N2...
✅ Alerte ~123456 enrichie !
```

**Dans TheHive (navigateur) tu verras :**
- L'alerte apparaît dans la liste
- En cliquant dessus, tu vois l'analyse IA :
  - `📋 TRIAGE SOC N1` : Le verdict (vrai/faux positif)
  - `🔍 INVESTIGATION SOC N2 (RCA)` : L'analyse de la cause racine

### Étape 6 : Montre le script multi-tenant
```bash
# Montre qu'on peut créer une instance dédiée pour un client
./k8s/deploy-tenant.sh --tenant-name demo-soutenance --dry-run

# → Le script génère 10 fichiers YAML = 26 ressources K8s
# → Prouve qu'on peut industrialiser la solution
```

---

# 6. Commandes utiles au quotidien

## Démarrer / Arrêter le cluster
```bash
# Démarrer
minikube start -p pfe-wazuh --memory=10240 --cpus=4

# Arrêter (les données sont conservées)
minikube stop -p pfe-wazuh

# Statut
minikube status -p pfe-wazuh
```

## Surveiller le cluster
```bash
# Voir tous les pods (avec leur état)
kubectl get pods -A

# Voir la consommation RAM/CPU
kubectl top nodes
kubectl top pods -A

# Voir les événements récents (utile pour le debug)
kubectl get events -A --sort-by=.metadata.creationTimestamp | tail -20
```

## Logs des composants
```bash
# Logs du bot IA (les plus intéressants)
kubectl logs -l app=ai-soc-bot -n soc-tools -f

# Logs de Wazuh Manager
kubectl logs wazuh-manager-master-0 -n wazuh --tail=50

# Logs de TheHive
kubectl logs -l app=thehive -n soc-tools --tail=50

# Logs de Cortex
kubectl logs -l app=cortex -n soc-tools --tail=20

# Logs d'Ollama (le moteur IA)
kubectl logs -l app=ollama -n soc-tools --tail=20
```

## Redémarrer un composant qui bug
```bash
# Méthode douce : redémarrer un Deployment
kubectl rollout restart deployment/ai-soc-bot -n soc-tools

# Méthode forte : supprimer le pod (K8s le recrée automatiquement)
kubectl delete pod -l app=thehive -n soc-tools

# Forcer la suppression d'un pod bloqué
kubectl delete pod NOM_DU_POD -n NAMESPACE --force --grace-period=0
```

## Accéder à un pod (pour le debug)
```bash
# Ouvrir un shell dans le pod Wazuh Manager
kubectl exec -it wazuh-manager-master-0 -n wazuh -- bash

# Tester la connectivité depuis le bot IA
kubectl exec deploy/ai-soc-bot -n soc-tools -- python3 -c "
import urllib.request
print(urllib.request.urlopen('http://ollama:11434/').read().decode())
"
```

---

# 7. Dépannage — Quand ça ne marche pas

## ❌ Problème : Un pod est en "Pending"
```bash
kubectl describe pod NOM_DU_POD -n NAMESPACE | tail -20
```
**Cause probable** : Pas assez de RAM ou CPU disponible.  
**Solution** : 
```bash
# Voir la RAM utilisée
kubectl top nodes
# Si > 90%, il faut supprimer des pods non essentiels
```

## ❌ Problème : Un pod est en "CrashLoopBackOff"
```bash
kubectl logs NOM_DU_POD -n NAMESPACE --previous
```
**Cause probable** : Le programme dans le pod crash au démarrage.  
**Solution** : Vérifier les logs pour comprendre l'erreur (souvent un problème de RAM JVM).

## ❌ Problème : "OOMKilled" (Out Of Memory)
**Cause** : Le pod a dépassé sa limite de RAM.  
**Solution** : Augmenter la limite dans le fichier YAML :
```yaml
resources:
  limits:
    memory: "2Gi"  # Augmenter cette valeur
```

## ❌ Problème : Le bot IA dit "Ollama: timed out"
**Cause** : TinyLlama met trop de temps à répondre (normal sur CPU, ~2-5 min par alerte).  
**Solution** : Attendre. Le timeout est de 300 secondes. Si ça persiste, vérifier qu'Ollama est Running.

## ❌ Problème : Le bot IA dit "TheHive: Connection refused"
**Cause** : TheHive n'est pas encore prêt (Cassandra démarre lentement).  
**Solution** : Attendre 5-10 minutes. Vérifier :
```bash
kubectl get pods -n soc-tools -l app=thehive
# Doit être 1/1 Running
```

## ❌ Problème : Les pods ne démarrent pas après un reboot
```bash
# Relancer Minikube
minikube start -p pfe-wazuh --memory=10240 --cpus=4

# Attendre 2-3 minutes que K8s redémarre tous les pods
sleep 120 && kubectl get pods -A | grep -v kube-system
```

---

# 8. Glossaire

| Terme | Explication Simple |
|---|---|
| **SIEM** | Un système qui collecte tous les logs de sécurité et les analyse (comme une caméra de surveillance + alarme) |
| **SOC** | Le bureau des gens qui surveillent les écrans de sécurité 24h/24 |
| **SOC N1** | Le "premier filtre" : séparer les vraies alertes des fausses alertes |
| **SOC N2** | L'"enquêteur" : analyser en profondeur les vraies alertes |
| **RCA** | Root Cause Analysis : trouver POURQUOI l'incident s'est produit |
| **SOAR** | Un outil qui automatise la réponse aux incidents (ici : TheHive) |
| **IDS** | Un "radar" qui surveille le trafic réseau (ici : Suricata) |
| **Pod** | La plus petite unité K8s = un conteneur qui tourne (comme un programme) |
| **Namespace** | Un "dossier" dans K8s pour séparer les composants (comme des étages dans un immeuble) |
| **Deployment** | Un objet K8s qui dit "je veux X copies de ce pod, et relance-le s'il crash" |
| **StatefulSet** | Comme un Deployment, mais pour les bases de données (garde les données entre les redémarrages) |
| **DaemonSet** | Un pod qui tourne sur CHAQUE machine du cluster (ici : Suricata, 1 par nœud) |
| **Service** | Une "porte d'entrée" stable pour accéder à un pod (même si le pod change d'IP) |
| **ConfigMap** | Un moyen de passer de la configuration ou du code à un pod (comme une clé USB) |
| **RBAC** | Role-Based Access Control : "qui a le droit de faire quoi" |
| **NetworkPolicy** | Un pare-feu entre les pods (qui peut parler à qui) |
| **Zero Trust** | "Ne fais confiance à personne, vérifie tout" — philosophie de sécurité |
| **LLM** | Large Language Model : un modèle d'IA comme ChatGPT (ici : TinyLlama) |
| **Helm** | Un "gestionnaire de packages" pour Kubernetes (comme apt pour Ubuntu) |
| **Kustomize** | Un outil K8s pour personnaliser des fichiers YAML sans les modifier directement |
| **HPA** | Horizontal Pod Autoscaler : K8s ajoute automatiquement des pods si la charge augmente |
| **Multi-tenant** | Servir plusieurs clients sur la même infrastructure, chacun isolé des autres |
| **API REST** | Une interface standard pour que les programmes communiquent entre eux via HTTP |
| **JWT** | JSON Web Token : un "ticket d'entrée" numérique pour l'authentification |
