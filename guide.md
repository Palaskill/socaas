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
│                    12 Go RAM / 4 CPUs                            │
│                                                                  │
│  ┌─ Namespace: wazuh ──────────────────────────────────────┐    │
│  │                                                          │    │
│  │  🔍 Suricata (DaemonSet)                                │    │
│  │     Surveille le trafic réseau                           │    │
│  │     Écrit dans /var/log/suricata/eve.json                │    │
│  │          │                                               │    │
│  │          ▼                                               │    │
│  │  📡 Wazuh Manager (StatefulSet)                         │    │
│  │     Reçoit les alertes Suricata + système                │    │
│  │     Lance custom-w2thive.py → POST /api/alert ───────┐   │    │
│  │          │                                           │   │    │
│  │          ▼                                           │   │    │
│  │  💾 Wazuh Indexer (StatefulSet)                      │   │    │
│  │     Stocke les logs (OpenSearch)                     │   │    │
│  │          │                                           │   │    │
│  │          ▼                                           │   │    │
│  │  🖥️ Wazuh Dashboard (Deployment)                    │   │    │
│  │     Interface web de visualisation                   │   │    │
│  │                                                      │   │    │
│  └──────────────────────────────────────────────────────┘   │    │
│                                                             │    │
│  ┌─ Namespace: soc-tools ──────────────────────────────┐    │    │
│  │                                                     │ ◄──┘    │
│  │  🦋 TheHive 4.1.24 (Deployment, AGPLv3, no-license)│         │
│  │     Gestion de cas / incidents                      │         │
│  │     API : POST /api/alert (PAS /api/v1/alert)       │         │
│  │          │                  │                       │         │
│  │          ▼                  ▼                       │         │
│  │  🔬 Cortex 3.1.7        🗄️ thehive4-cassandra      │         │
│  │  Analyse threat intel    (graph storage)            │         │
│  │       │                                             │         │
│  │       └──→ shared cortex-elasticsearch (ES 7.17) ◄──┐│        │
│  │            • index thehive (TheHive 4)              ││        │
│  │            • index cortex_6 (Cortex)                ││        │
│  │                                                     ││        │
│  │  🤖 AI SOC Bot v3 (Deployment)                      ││        │
│  │     Lit les alertes (POST /api/alert/_search)       ││        │
│  │     toutes les 15 secondes                          ││        │
│  │          │                                          ││        │
│  │          ▼                                          ││        │
│  │  🧠 Ollama / qwen2:1.5b (Deployment)                ││        │
│  │     Phase N1 : Triage (Vrai/Faux positif)           ││        │
│  │     Phase N2 : Investigation RCA (si Vrai Positif)  ││        │
│  │          │                                          ││        │
│  │          ▼                                          ││        │
│  │     PATCH /api/alert/{id} → enrichissement IA  ─────┘│        │
│  │                                                      │        │
│  └──────────────────────────────────────────────────────┘        │
│                                                                  │
│  🔐 Sécurité transversale :                                      │
│     • RBAC (3 ServiceAccounts, 3 Roles, 3 RoleBindings)          │
│     • NetworkPolicies (9 règles Zero Trust)                      │
│     • Chaque namespace isolé par défaut (deny-all)               │
│                                                                  │
└──────────────────────────────────────────────────────────────────┘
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
| 6 | **Ollama** | Analyse N1 (triage) via le LLM ; le N2 (investigation/RCA) est ensuite construit de façon déterministe (playbook), **sans** appel LLM |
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
│   ├── 🦋 thehive4-stack.yaml          ← Stack TheHive 4 (Cassandra + TheHive 4 + Cortex link)
│   ├── 🔬 cortex-deployment.yaml       ← Déploiement Cortex (analyse threat intel)
│   ├── 🗃️ cortex-elasticsearch.yaml    ← ES 7.17.12 partagé Cortex/TheHive 4
│   ├── 🧠 ollama-deployment.yaml       ← Déploiement Ollama (moteur IA)
│   ├── 🤖 ai-soc-bot-deployment.yaml   ← Bot IA SOC (ConfigMap + Deployment)
│   ├── 🐍 ai-soc-bot.py               ← Script Python du bot (version locale)
│   ├── 🐍 custom-w2thive.py            ← Pont Wazuh → TheHive (API /api/alert)
│   ├── 🐚 custom-w2thive               ← Wrapper shell du pont ci-dessus
│   ├── 🛠️ bootstrap-cortex.sh          ← Bootstrap superadmin Cortex (admin/thehive1234)
│   ├── 🚀 deploy-tenant.sh             ← Script magique multi-tenant (~600 lignes)
│   └── ⚠️ thehive-values.yaml          ← OBSOLETE (config Helm TheHive 5, gardé pour historique)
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

# Helm n'est PLUS requis pour ce projet (TheHive 4 utilise des manifests
# directs, pas un chart Helm). On l'installe quand même au cas où :
helm version 2>/dev/null || echo "Helm non installé — pas critique pour TheHive 4"
```

## Étape 1 : Démarrer le cluster Kubernetes

```bash
# Créer/démarrer le cluster Minikube avec 12 Go de RAM et 4 CPUs
minikube start -p pfe-wazuh --memory=12288 --cpus=4

# POURQUOI ces paramètres ?
# • 12288 Mo = 12 Go : 10 Go n'étaient pas suffisants une fois ajoutés
#   cortex-elasticsearch (ES 7.17 dédié) et le bot IA. Bumpé à 12 Go le 2026-05-06.
# • 4 CPUs = 4 cœurs (Cassandra + Elasticsearch + Java services = gourmands)
# • -p pfe-wazuh = nom du profil (isolation par rapport à d'autres clusters Minikube)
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

> **🔄 Migration TheHive 5 → TheHive 4 (2026-05-07)**
> Le projet utilisait initialement TheHive 5.7 (chart Helm officiel). Après l'expiration de la **licence Enterprise d'essai (15 jours)**, la plateforme s'est rabattue sur l'état "no-license" qui **bride toutes les permissions sensibles**, dont `manageAlert/update` indispensable au bot IA pour PATCHer une alerte. Aucune action UI ne peut restaurer ce droit (la limite est dans le moteur de licence côté serveur).
> Solution retenue : retour sur **TheHive 4.1.24** sous licence **AGPLv3 ouverte** (pré-rachat StrangeBee), sans concept de licence. RBAC plus simple (perm `manageAlert` unique), permissions complètes par défaut. Détails dans `05_thehive_cortex.md` § 2.

```bash
# Créer le namespace soc-tools (s'il n'existe pas déjà)
kubectl create namespace soc-tools 2>/dev/null

# Déployer Cortex + ES dédié (TheHive 4 réutilise cet ES, voir étape 6 plus bas)
kubectl apply -f k8s/cortex-elasticsearch.yaml
kubectl apply -f k8s/cortex-deployment.yaml

# Déployer TheHive 4 (Cassandra + TheHive 4.1.24 + ConfigMap application.conf)
kubectl apply -f k8s/thehive4-stack.yaml

# POURQUOI le manifest custom thehive4-stack.yaml ?
# • Il n'existe pas de chart Helm officiel maintenu pour TheHive 4
# • On bride Cassandra à 1.5 Go (heap 1024 Mo) et TheHive 4 à 1.28 Go
# • TheHive 4 réutilise cortex-elasticsearch (économie de ~1 Go vs un ES dédié)
#   — pas de conflit, les deux services écrivent dans des index distincts
#   (cortex_* pour Cortex, thehive* pour TheHive 4)
# • Cassandra démarre en ~1 min, TheHive 4 finit son init schéma en ~3 min
```

**Vérification (attendre 3-5 minutes au premier démarrage) :**
```bash
kubectl get pods -n soc-tools
# Sortie attendue :
# NAME                             READY   STATUS    AGE
# cortex-xxxxx                     1/1     Running   ...
# cortex-elasticsearch-xxxxx       1/1     Running   ...
# thehive4-xxxxx                   1/1     Running   ...
# thehive4-cassandra-0             1/1     Running   ...
```

> **TheHive 4 auto-init** : pas besoin du flow "Update Database" comme dans Cortex. TheHive 4 crée automatiquement le compte par défaut **`admin@thehive.local` / `secret`** au premier démarrage.

## Étape 4 : Configurer le pont Wazuh → TheHive 4

> ⚠️ Le script `custom-w2thive.py` a été **patché pour TheHive 4** : il appelle `POST /api/alert` (sans préfixe `/v1`, contrairement à TheHive 5). Le bot IA `ai-soc-bot.py` a été patché de la même manière (`POST /api/alert/_search` pour lister, `PATCH /api/alert/{id}` pour enrichir).

### 4a. Créer l'organisation SOC + le bot user dans TheHive 4

```bash
# Variables : login admin par défaut auto-créé par TheHive 4
ADMIN_AUTH=$(printf 'admin@thehive.local:secret' | base64)

# Créer l'organisation SOC
kubectl exec deploy/ai-soc-bot -n soc-tools -- python3 -c "
import urllib.request, json
urllib.request.urlopen(urllib.request.Request('http://thehive:9000/api/v1/organisation',
    method='POST',
    data=json.dumps({'name':'SOC','description':'SOC PFE'}).encode(),
    headers={'Authorization':'Basic $ADMIN_AUTH','Content-Type':'application/json'}), timeout=10)
"

# Créer le bot Service user dans SOC
kubectl exec deploy/ai-soc-bot -n soc-tools -- python3 -c "
import urllib.request, json
urllib.request.urlopen(urllib.request.Request('http://thehive:9000/api/v1/user',
    method='POST',
    data=json.dumps({'login':'wazuh@pfe.local','name':'Wazuh API Bot',
                     'profile':'analyst','organisation':'SOC','type':'service'}).encode(),
    headers={'Authorization':'Basic $ADMIN_AUTH','Content-Type':'application/json'}), timeout=10)
"

# Générer une API Key (NON restreinte — différence majeure avec TheHive 5 !)
kubectl exec deploy/ai-soc-bot -n soc-tools -- python3 -c "
import urllib.request
print(urllib.request.urlopen(urllib.request.Request(
    'http://thehive:9000/api/v1/user/wazuh@pfe.local/key/renew', method='POST',
    headers={'Authorization':'Basic $ADMIN_AUTH'}), timeout=10).read().decode())
"
# → copie la clé renvoyée (ex: XkF/fU2zz2GRuLoW0qJJUC19ix37PLUW)
```

### 4b. Copier le script de traduction dans le pod Wazuh Manager
```bash
kubectl cp k8s/custom-w2thive.py wazuh/wazuh-manager-master-0:/var/ossec/integrations/custom-w2thive.py
kubectl cp k8s/custom-w2thive    wazuh/wazuh-manager-master-0:/var/ossec/integrations/custom-w2thive
kubectl exec wazuh-manager-master-0 -n wazuh -- chmod 750 /var/ossec/integrations/custom-w2thive{,.py}
kubectl exec wazuh-manager-master-0 -n wazuh -- chown root:wazuh /var/ossec/integrations/custom-w2thive{,.py}
```

### 4c. Ajouter le bloc `<integration>` dans `/var/ossec/etc/ossec.conf`

```xml
<integration>
  <name>custom-w2thive</name>
  <hook_url>http://thehive.soc-tools.svc.cluster.local:9000</hook_url>
  <api_key>COLLER_LA_CLE_GENEREE_EN_4a</api_key>
  <level>3</level>
  <alert_format>json</alert_format>
</integration>
```

```bash
# Recharger Wazuh pour appliquer la nouvelle conf
kubectl exec wazuh-manager-master-0 -n wazuh -- /var/ossec/bin/wazuh-control restart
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

## Étape 6 : Cortex et son lien avec TheHive 4

> Cortex est déjà déployé en parallèle de TheHive 4 (cf. Étape 3). Ici on configure ses utilisateurs/analyzers et on relie TheHive 4 à Cortex.

### 6a. Bootstrap superadmin Cortex (première fois)

```bash
./k8s/bootstrap-cortex.sh
# → crée admin/thehive1234
```

### 6b. Configuration Cortex via UI (`http://localhost:9001` après port-forward)

```bash
kubectl port-forward svc/cortex -n soc-tools 9001:9001
```

Puis dans l'UI Cortex (login `admin / thehive1234`) :
1. **Organizations** → créer **SOC** (Active)
2. Dans SOC → **Users** → créer 2 utilisateurs :
   - `socadmin` (read, analyze, **orgadmin**) + mot de passe
   - `thehive-integration` (read, analyze) + **API Key** (bouton 🔑)
3. Se déconnecter et se reconnecter en `socadmin` → **Organization** → onglet **Analyzers** → activer 3-5 analyzers (ex: MaxMind_GeoIP, Cyberprotect_ThreatScore, Abuse_Finder)
4. Récupérer la clé API de `thehive-integration` (👁 Reveal)

Détails complets dans `05_thehive_cortex.md` § 4.5.

### 6c. Connecter TheHive 4 à Cortex (config-as-code)

> Différence avec TheHive 5 : **pas de panneau "Connectors" dans l'UI TheHive 4**. La config Cortex se déclare dans `application.conf` du ConfigMap `thehive4-config`.

Édite `k8s/thehive4-stack.yaml` et remplace le placeholder par la clé de l'étape 6b :

```hocon
cortex {
  servers = [
    {
      name = "cortex-local"
      url = "http://cortex:9001"
      auth { type = "bearer", key = "COLLER_LA_CLE_CORTEX_ICI" }
      includedTheHiveOrganisations = ["*"]
    }
  ]
}
```

```bash
kubectl apply -f k8s/thehive4-stack.yaml
kubectl rollout restart deployment/thehive4 -n soc-tools
```

**Vérification :**
```bash
kubectl exec deploy/thehive4 -n soc-tools -- curl -s http://localhost:9000/api/status \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['connectors']['cortex'])"
# → {'enabled': True, 'status': 'OK', 'servers': [{'name': 'cortex-local', 'status': 'OK', ...}]}
```

## Étape 7 : Déployer Ollama + le Bot IA SOC

```bash
# 7a. Déployer Ollama (le moteur d'intelligence artificielle)
kubectl apply -f k8s/ollama-deployment.yaml

# POURQUOI ?
# Ollama est un serveur qui fait tourner des modèles IA (LLM).
# Au démarrage, il télécharge automatiquement "qwen2:1.5b" (~934 Mo),
# un modèle multilingue d'Alibaba (1.5 milliard de paramètres) qui
# gère bien le français et suit fidèlement les schémas JSON imposés.
# C'est l'équivalent d'un mini-ChatGPT qui tourne EN LOCAL,
# sans envoyer aucune donnée sur Internet. Le pod Ollama est dimensionné
# à 2.2 Gi de RAM pour ce modèle.
# Note historique : tinyllama (incohérent) → qwen2:0.5b (triage limité)
# → qwen2:1.5b (choix final, mai 2026 ; cluster bumpé à 12 Go).

# 7b. Déployer le Bot IA SOC (le cerveau analytique)
kubectl apply -f k8s/ai-soc-bot-deployment.yaml

# POURQUOI ?
# Ce bot Python tourne en boucle. Toutes les 15 secondes :
# 1. Il interroge TheHive : "Y a-t-il de nouvelles alertes ?"
# 2. PHASE N1 (Triage) via le LLM Ollama : "Vrai ou faux positif ?
#    Urgence ? Type d'attaque ?"
# 3. PHASE N2 (Investigation) : si c'est un vrai positif, le bot construit
#    un RCA de façon DÉTERMINISTE (playbook par type d'attaque) — PAS un
#    2e appel LLM : cause racine, impact, chaîne d'attaque, recommandations.
# 4. Il met à jour l'alerte dans TheHive avec l'analyse (N1 + N2)
```

**Vérification :**
```bash
# Vérifier que tout tourne
kubectl get pods -n soc-tools
# → ollama-xxxxx       1/1   Running
# → ai-soc-bot-xxxxx   1/1   Running

# Suivre les logs du bot en temps réel
kubectl logs -l app=ai-soc-bot -n soc-tools -f
# → 🤖 AI SOC Bot v3 | Model=qwen2:1.5b | DedupWindow=300s | Poll=15s
# → 🛡️  Anti-flood | window=60s threshold=30 sigThreshold=15 maxLLM/cycle=5
# → 🚨 Suricata: Alert - SURICATA STREAM excessive retransmissions  [sev=BASSE]  rate=1/60s  KB=oui
# → 📋 N1: VRAI_POSITIF / CRITIQUE / Scan_reseau / MITRE T1046 [llm]
# → ✅ Alerte ~xxxxx enrichie
```

## Étape 8 : Vérifier que TOUT fonctionne

```bash
# Commande unique pour tout vérifier d'un coup
kubectl get pods -A | grep -v kube-system

# Sortie attendue (10 pods, tous en Running 1/1) :
# soc-tools     ai-soc-bot-xxxxx              1/1   Running
# soc-tools     cortex-xxxxx                  1/1   Running
# soc-tools     cortex-elasticsearch-xxxxx    1/1   Running
# soc-tools     ollama-xxxxx                  1/1   Running
# soc-tools     thehive4-xxxxx                1/1   Running
# soc-tools     thehive4-cassandra-0          1/1   Running
# wazuh         suricata-xxxxx                1/1   Running
# wazuh         wazuh-dashboard-xxxxx         1/1   Running
# wazuh         wazuh-indexer-0               1/1   Running
# wazuh         wazuh-manager-master-0        1/1   Running

# Note : pas de minio ni d'elasticsearch séparé pour TheHive contrairement à TH5 —
# TheHive 4 réutilise cortex-elasticsearch (économie de RAM).
```

## Étape 9 : Accéder aux interfaces web

```bash
# Ouvrir le Dashboard Wazuh (dans un terminal séparé)
kubectl port-forward svc/dashboard -n wazuh 5601:443
# → Navigateur : https://localhost:5601
# → Login : admin / SecretPassword (ou selon ta config)

# Ouvrir TheHive (dans un autre terminal)
kubectl port-forward svc/thehive -n soc-tools 9000:9000
# → Navigateur : http://localhost:9000
# → Login : admin@thehive.local / secret (premier login)

# Ouvrir Cortex (dans un autre terminal)
kubectl port-forward svc/cortex -n soc-tools 9001:9001
# → Navigateur : http://localhost:9001
# → Login superadmin : admin / thehive1234 (créé par bootstrap-cortex.sh)
# → Login orgadmin SOC : socadmin / socadmin (créé manuellement à l'Étape 6b)
```

---

# 5. Le scénario complet — Simuler une attaque

## 📍 Scénario : Un pirate scanne ton réseau

C'est le scénario que tu peux montrer à ton encadrant en direct.

### Étape 1 : Vérifie que tout est Running
```bash
kubectl get pods -A | grep -v kube-system | grep -c "Running"
# → Doit afficher 10 (TheHive 4 a ~1 pod en moins que TheHive 5 qui avait minio)
```

### Étape 2 : Ouvre les logs du bot IA en temps réel
```bash
# Terminal 1 : Suivre le bot IA
kubectl logs -l app=ai-soc-bot -n soc-tools -f
```

### Étape 3 : Ouvre TheHive 4 pour voir les alertes
```bash
# Terminal 2 : Port-forward TheHive 4
kubectl port-forward svc/thehive -n soc-tools 9000:9000
# → Ouvre http://localhost:9000 dans le navigateur
# → Login : admin@thehive.local / secret
# → Bascule sur l'organisation SOC (sélecteur d'org en haut)
# → Menu de gauche : Alerts (les alertes Wazuh apparaissent ici)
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
🚨 Suricata: Alert - SURICATA STREAM excessive retransmissions  [sev=BASSE]  rate=1/60s  KB=oui
📋 N1: VRAI_POSITIF / CRITIQUE / Scan_reseau / MITRE T1046 [llm]
✅ Alerte ~24624 enrichie
```

**Dans TheHive 4 (navigateur, org SOC) tu verras :**
- L'alerte apparaît dans **Alerts** avec son titre Suricata
- En cliquant dessus, la **description** affiche l'analyse IA :
  - `📋 TRIAGE SOC N1` : verdict (vrai/faux positif), urgence, type d'attaque, MITRE technique
  - `🔍 INVESTIGATION SOC N2 (RCA)` : impact, périmètre, cause racine, chaîne d'attaque, recommandations (immédiat/court/long terme), IoCs, confiance — **généré de façon déterministe** (playbook), pas par le LLM
- Tu peux ensuite **promouvoir l'alerte en Case** (bouton "Import") puis **Run analyzers Cortex** sur les observables IP/domaine pour enrichir avec MaxMind GeoIP, ThreatScore, etc.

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
minikube start -p pfe-wazuh --memory=12288 --cpus=4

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

# Logs de TheHive 4
kubectl logs -l app=thehive4 -n soc-tools --tail=50

# Logs de Cassandra (backend graph TheHive 4)
kubectl logs thehive4-cassandra-0 -n soc-tools --tail=20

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
kubectl delete pod -l app=thehive4 -n soc-tools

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
**Cause** : qwen2:1.5b met trop de temps à répondre (normal sur CPU, ~30 s à 2 min par alerte selon la charge).
**Solution** : Attendre. Le timeout est de 300 secondes. Si ça persiste, vérifier qu'Ollama est Running.

## ❌ Problème : Le bot IA dit "TheHive: Connection refused"
**Cause #1** — TheHive n'est pas encore prêt au premier démarrage (Cassandra + schema TheHive 4 prend ~3 min).
**Cause #2** — TheHive vient d'être redéployé (`kubectl rollout restart`) ; pendant ~30 s l'ancien pod termine avant que le nouveau soit Ready, le bot retry et passe.
**Solution** :
```bash
kubectl get pods -n soc-tools -l app=thehive4
# Doit être 1/1 Running. Si oui et le bot continue à râler → kubectl rollout restart deployment/ai-soc-bot -n soc-tools
```

## ❌ Problème : Le bot IA dit "PATCH: HTTP Error 403: Forbidden"
**Cause spécifique TheHive 5 (résolue en migrant vers TheHive 4)** : la licence Enterprise d'essai a expiré et la plateforme bloque `manageAlert/update`.
**Solution** : on est passés sur **TheHive 4.1.24** AGPLv3 (cf. Étape 3). Si ce message réapparaît sous TheHive 4, c'est que la clé API a été révoquée — régénérer via :
```bash
kubectl exec deploy/ai-soc-bot -n soc-tools -- python3 -c "
import urllib.request, base64
auth = base64.b64encode(b'admin@thehive.local:secret').decode()
print(urllib.request.urlopen(urllib.request.Request(
    'http://thehive:9000/api/v1/user/wazuh@pfe.local/key/renew',
    method='POST', headers={'Authorization':f'Basic {auth}'}), timeout=10).read().decode())
"
# → coller la nouvelle clé dans ai-soc-bot-deployment.yaml + ossec.conf, redémarrer
```

## ❌ Problème : Les pods ne démarrent pas après un reboot
```bash
# Relancer Minikube avec les bonnes ressources
minikube start -p pfe-wazuh --memory=12288 --cpus=4

# Attendre 2-3 minutes que K8s redémarre tous les pods
kubectl get pods -A | grep -v kube-system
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
| **LLM** | Large Language Model : un modèle d'IA comme ChatGPT (ici : qwen2:1.5b, pour le triage N1) |
| **Helm** | Un "gestionnaire de packages" pour Kubernetes (comme apt pour Ubuntu) — utilisé initialement pour TheHive 5, plus nécessaire avec TheHive 4 |
| **Kustomize** | Un outil K8s pour personnaliser des fichiers YAML sans les modifier directement |
| **HPA** | Horizontal Pod Autoscaler : K8s ajoute automatiquement des pods si la charge augmente |
| **Multi-tenant** | Servir plusieurs clients sur la même infrastructure, chacun isolé des autres |
| **API REST** | Une interface standard pour que les programmes communiquent entre eux via HTTP |
| **JWT** | JSON Web Token : un "ticket d'entrée" numérique pour l'authentification |
| **AGPLv3** | Licence open-source forte (utilisée par TheHive 4) — pas de notion de licence d'essai ni de bridage |
| **JanusGraph** | Moteur de stockage graph utilisé par TheHive 4 (backend Cassandra + ES) |
