# Guide Fonctionnel — PFE SIEM Cloud-Native

> Guide opérationnel orienté **scénarios** : déploiement sur une nouvelle machine, démos d'attaque, ajout d'un nouveau client multi-tenant, dépannage.
>
> Pour la partie pédagogique (architecture, concepts, analogies), voir `guide.md`.
> Pour la partie sprint par sprint, voir les fichiers `00_*.md` à `08_*.md`.

---

## Table des matières

1. [Prérequis matériels et logiciels](#1-prérequis-matériels-et-logiciels)
2. [Déploiement initial sur un nouveau PC](#2-déploiement-initial-sur-un-nouveau-pc)
3. [Démarrer / arrêter le cluster au quotidien](#3-démarrer--arrêter-le-cluster-au-quotidien)
4. [Vérifier que la plateforme est saine](#4-vérifier-que-la-plateforme-est-saine)
5. [Scénario A — Détection d'une attaque Nmap (démo soutenance)](#5-scénario-a--détection-dune-attaque-nmap-démo-soutenance)
6. [Scénario B — Ajouter un nouveau client (multi-tenant)](#6-scénario-b--ajouter-un-nouveau-client-multi-tenant)
7. [Scénario C — Tester la résilience (auto-healing)](#7-scénario-c--tester-la-résilience-auto-healing)
8. [Scénario D — Tester l'auto-scaling (HPA)](#8-scénario-d--tester-lauto-scaling-hpa)
9. [Accès aux interfaces web](#9-accès-aux-interfaces-web)
10. [Dépannage rapide — les vrais pièges](#10-dépannage-rapide--les-vrais-pièges)
11. [Annexes — identifiants, ports, URLs](#11-annexes--identifiants-ports-urls)

---

## 1. Prérequis matériels et logiciels

### 1.1 Matériel minimum

| Ressource | Minimum | Recommandé |
|---|---|---|
| RAM | 16 Go | 16 Go |
| CPU | 4 cœurs | 8 cœurs |
| Disque libre | 50 Go SSD | 100 Go SSD |
| OS | Linux (Ubuntu 22.04 testé) | Linux (Ubuntu 22.04+) |

> **Important** : avec moins de 16 Go de RAM, le cluster ne pourra pas démarrer sans saturer le système. Le PFE n'est pas viable sur un PC à 8 Go.

### 1.2 Logiciels requis

```bash
# Versions testées
docker            >= 24.0
minikube          >= 1.38
kubectl           >= 1.35
helm              >= 3.0
git               >= 2.30
nmap              >= 7.80   (uniquement pour le scénario d'attaque)
```

### 1.3 Installation des outils sur Ubuntu 22.04

```bash
# Docker
sudo apt-get update
sudo apt-get install -y ca-certificates curl gnupg
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(lsb_release -cs) stable" | sudo tee /etc/apt/sources.list.d/docker.list
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io
sudo usermod -aG docker $USER  # Puis se déconnecter / reconnecter

# Minikube
curl -LO https://storage.googleapis.com/minikube/releases/latest/minikube-linux-amd64
sudo install minikube-linux-amd64 /usr/local/bin/minikube
rm minikube-linux-amd64

# kubectl
curl -LO "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
sudo install -o root -g root -m 0755 kubectl /usr/local/bin/kubectl
rm kubectl

# Helm
curl https://baltocdn.com/helm/signing.asc | gpg --dearmor | sudo tee /usr/share/keyrings/helm.gpg > /dev/null
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/helm.gpg] https://baltocdn.com/helm/stable/debian/ all main" | sudo tee /etc/apt/sources.list.d/helm-stable-debian.list
sudo apt-get update
sudo apt-get install -y helm

# nmap (pour le scénario de démo)
sudo apt-get install -y nmap
```

### 1.4 Vérifier l'installation

```bash
docker version
minikube version
kubectl version --client
helm version
```

---

## 2. Déploiement initial sur un nouveau PC

> Ces étapes correspondent à la **première installation** du projet sur une machine vierge. Elles ne sont à faire **qu'une seule fois**. Pour les démarrages quotidiens suivants, voir la section 3.

### 2.1 Récupérer le code du projet

```bash
# Soit par git clone (si remote configuré)
git clone <url-du-dépôt> ~/Desktop/PFE
cd ~/Desktop/PFE

# Soit par copie directe (USB, scp, rsync) du dossier complet
# Le dossier doit contenir :
#   - les fichiers 00_*.md à 08_*.md, guide.md, GUIDE_FONCTIONNEL.md
#   - le dossier k8s/ (manifests + deploy-tenant.sh)
#   - le dossier wazuh-kubernetes/ (dépôt officiel patché)
```

### 2.2 Démarrer le cluster Minikube

```bash
minikube start -p pfe-wazuh --memory=10240 --cpus=4 --driver=docker
minikube addons enable metrics-server -p pfe-wazuh
```

> **Pourquoi ces paramètres ?**
> - `--memory=10240` : 10 Go alloués au cluster, 6 Go laissés à Ubuntu pour ne pas freezer.
> - `--cpus=4` : Cassandra et OpenSearch sont gourmands.
> - `-p pfe-wazuh` : profil dédié, ne pollue pas un autre cluster Minikube éventuel.
> - `metrics-server` : nécessaire pour le HPA (auto-scaling).

### 2.3 Générer les certificats TLS de Wazuh

```bash
cd ~/Desktop/PFE/wazuh-kubernetes/wazuh/certs/indexer_cluster
./generate_certs.sh

cd ~/Desktop/PFE/wazuh-kubernetes/wazuh/certs/dashboard_http
./generate_certs.sh
```

### 2.4 Déployer la stack Wazuh + Suricata

```bash
cd ~/Desktop/PFE/wazuh-kubernetes
kubectl apply -k wazuh/
```

Attendre 5 à 10 minutes (téléchargement de plusieurs Go d'images Docker la première fois).

### 2.5 Appliquer la sécurité (RBAC + NetworkPolicies)

```bash
cd ~/Desktop/PFE
kubectl apply -f k8s/rbac-policies.yaml
kubectl apply -f k8s/network-policies.yaml
```

### 2.6 Déployer TheHive (via Helm)

```bash
helm repo add thehive https://strangebee.github.io/helm-charts
helm repo update
kubectl create namespace soc-tools 2>/dev/null || true
helm install thehive thehive/thehive -n soc-tools -f k8s/thehive-values.yaml
```

Attendre 5 à 10 minutes (Cassandra + Elasticsearch démarrent lentement).

### 2.7 Déployer Cortex, Ollama, AI SOC Bot

```bash
kubectl apply -f k8s/cortex-deployment.yaml
kubectl apply -f k8s/ollama-deployment.yaml
kubectl apply -f k8s/ai-soc-bot-deployment.yaml
```

> **Note sur Cortex** : le manifest pointe par défaut vers `thehive-elasticsearch` mais le chart Helm de TheHive 5.x déploie un Elasticsearch en version 9.x, **incompatible avec Cortex 3.1.7** (Cortex parle ES 7.x uniquement). Cortex démarrera mais sa migration de base échouera au premier lancement. Voir section 10.4 pour les options.

### 2.8 Configurer le pont Wazuh → TheHive

```bash
# Copier le script de traduction dans le pod Wazuh Manager
kubectl cp k8s/custom-w2thive.py wazuh/wazuh-manager-master-0:/var/ossec/integrations/custom-w2thive.py
kubectl cp k8s/custom-w2thive    wazuh/wazuh-manager-master-0:/var/ossec/integrations/custom-w2thive

kubectl exec -n wazuh wazuh-manager-master-0 -- chmod 750 /var/ossec/integrations/custom-w2thive.py /var/ossec/integrations/custom-w2thive
kubectl exec -n wazuh wazuh-manager-master-0 -- chown root:wazuh /var/ossec/integrations/custom-w2thive.py /var/ossec/integrations/custom-w2thive

# Récupérer une API key dans TheHive (admin → user → create API key)
# puis ajouter dans /var/ossec/etc/ossec.conf du pod wazuh-manager-master-0 :
#
#   <integration>
#     <name>custom-w2thive</name>
#     <hook_url>http://thehive.soc-tools.svc.cluster.local:9000</hook_url>
#     <api_key>VOTRE_API_KEY</api_key>
#     <level>3</level>
#     <alert_format>json</alert_format>
#   </integration>
```

### 2.9 Vérification finale

```bash
kubectl get pods -A | grep -v kube-system
```

Tous les pods doivent être `Running 1/1` (compter ~11 pods : 4 dans `wazuh`, 7 dans `soc-tools`).

---

## 3. Démarrer / arrêter le cluster au quotidien

### 3.1 Démarrer après extinction du PC

```bash
minikube start -p pfe-wazuh --memory=10240 --cpus=4
# Attendre 2-3 minutes que Kubernetes redémarre tous les pods
kubectl get pods -A | grep -v kube-system
```

> Les données sont **conservées** entre redémarrages (volumes persistants).
> Si après 5 minutes des pods restent en `Init`, `ContainerCreating` ou `Error`, voir section 10.

### 3.2 Arrêter proprement (sauvegarde de l'état)

```bash
minikube stop -p pfe-wazuh
```

### 3.3 Tout détruire (pour repartir à zéro)

```bash
minikube delete -p pfe-wazuh
# Puis reprendre à la section 2.2
```

---

## 4. Vérifier que la plateforme est saine

### 4.1 Vue d'ensemble

```bash
# Tous les pods doivent être 1/1 Running
kubectl get pods -A | grep -v kube-system

# Consommation RAM/CPU
kubectl top nodes
kubectl top pods -A | grep -v kube-system

# Mémoire de l'hôte (doit avoir au moins 1 Go libre)
free -h | head -2
```

### 4.2 Tester chaque API

```bash
# Wazuh API (port-forward dans un autre terminal)
kubectl port-forward svc/wazuh -n wazuh 55000:55000 &
curl -k -u wazuh-wui:wazuh-wui https://localhost:55000/security/user/authenticate
# Doit renvoyer un token JWT

# TheHive API
kubectl port-forward svc/thehive -n soc-tools 9000:9000 &
curl -s http://localhost:9000/api/v1/status
# 200 (avec auth ouverte) ou 401 (auth protégée — c'est OK)

# Cortex API
kubectl port-forward svc/cortex -n soc-tools 9001:9001 &
curl -s http://localhost:9001/api/status
# Doit renvoyer la version Cortex

# Ollama API
kubectl port-forward svc/ollama -n soc-tools 11434:11434 &
curl -s http://localhost:11434/api/tags
# Doit renvoyer la liste des modèles disponibles (tinyllama)
```

### 4.3 Vérifier la sécurité réseau

```bash
# 9 NetworkPolicies attendues
kubectl get networkpolicies -A

# 3 ServiceAccounts attendus (un par namespace)
kubectl get sa -A | grep -E "wazuh-sa|soc-tools-sa|ai-module-sa"
```

---

## 5. Scénario A — Détection d'une attaque Nmap (démo soutenance)

> **C'est LE scénario à montrer en soutenance.** Il prouve que toute la chaîne fonctionne de bout en bout : `Suricata → Wazuh → TheHive → AI Bot → Ollama → TheHive enrichi`.

### 5.1 Préparation (3 terminaux ouverts)

**Terminal 1 — Suivre les logs du bot IA en direct**
```bash
kubectl logs -l app=ai-soc-bot -n soc-tools -f
```

**Terminal 2 — Ouvrir TheHive dans le navigateur**
```bash
kubectl port-forward svc/thehive -n soc-tools 9000:9000
# Navigateur : http://localhost:9000
# Login : admin@thehive.local / secret  (si premier login)
```

**Terminal 3 — Préparer le scan**
```bash
# Vérifier que tous les pods sont sains
kubectl get pods -A | grep -v kube-system | grep -v Running
# Sortie attendue : aucune ligne (= tout est Running)
```

### 5.2 Lancer l'attaque

```bash
sudo nmap -sS -A 10.244.0.0/16
```

**Décortiqué** :
- `-sS` : scan SYN furtif (technique d'attaquant classique)
- `-A` : détection d'OS, de versions de services, scripts NSE
- `10.244.0.0/16` : plage interne du cluster Kubernetes (réseau pod par défaut de Minikube)

Le scan dure 1 à 5 minutes selon la machine.

### 5.3 Ce qui se passe (en direct)

**Dans le Terminal 1 (logs du bot)**, on voit défiler :
```
🚨 Suricata: Alert - SURICATA STREAM excessive retransmissions ...
📋 N1: VERDICT: VRAI_POSITIF / URGENCE: BASSE / TYPE: Scan réseau...
🔍 → Investigation N2 (vrai positif détecté)
🧠 N2: IMPACT / CAUSE_RACINE / CHAÎNE_ATTAQUE / RECOMMANDATIONS
✅ Alerte ~12345 enrichie !
```

**Dans le Terminal 2 (navigateur TheHive)** :
1. Onglet **Alerts** : nouvelles alertes créées (titre type "Suricata: ...")
2. Cliquer sur une alerte : section **Description** enrichie avec :
   - `## TRIAGE SOC N1` — verdict, urgence, type d'attaque
   - `## INVESTIGATION SOC N2 (RCA)` — impact, cause racine, chaîne d'attaque, recommandations

### 5.4 Pendant la soutenance — points à mentionner

1. **L'IA tourne 100% en local** : aucune donnée client ne quitte le cluster. Argument confidentialité.
2. **Latence d'analyse** : ~2-5 min par alerte avec `tinyllama` sur CPU. En production avec GPU et `llama3-70b`, c'est <30 sec.
3. **Filtrage économique** : seules les alertes classées `VRAI_POSITIF` au N1 déclenchent une investigation N2. Les faux positifs s'arrêtent au triage.
4. **Le pipeline est asynchrone** : si le bot tombe, K8s le relance, et il rattrape le retard sur les alertes non analysées.

### 5.5 Variantes pour démo

```bash
# Scan plus agressif (plus de signatures déclenchées)
sudo nmap -sS -sU -A -p- 10.244.0.0/16

# Tentative d'exploitation Heartbleed (signature Suricata)
sudo nmap --script ssl-heartbleed -p 443 10.244.0.0/16

# Brute force SSH simulé
sudo nmap -p 22 --script ssh-brute --script-args userdb=users.txt,passdb=pass.txt 10.244.0.0/16
```

---

## 6. Scénario B — Ajouter un nouveau client (multi-tenant)

> Ce scénario illustre le **modèle MSSP** (Managed Security Service Provider) : un opérateur déploie une instance dédiée et isolée pour chaque client, en une seule commande.

### 6.1 Comprendre les deux modèles

| Modèle | Description | Cas d'usage |
|---|---|---|
| **Shared Platform** (sprints 1–6) | Tous les clients partagent les mêmes Wazuh / TheHive ; isolation par groupes d'agents. | PME, faible coût, tenants peu sensibles. |
| **Dedicated Instance** (sprint 7, ce scénario) | Chaque client a sa propre stack complète, isolée par namespace. | Banques, hôpitaux, défense, exigences réglementaires. |

### 6.2 Déployer un client dédié — cas simple

```bash
cd ~/Desktop/PFE
./k8s/deploy-tenant.sh --tenant-name banque-xyz
```

Le script va :
1. Créer un namespace `tenant-banque-xyz`
2. Y déployer un ServiceAccount + Role + RoleBinding (RBAC isolé)
3. Y appliquer 2 NetworkPolicies (deny-all par défaut + allow interne uniquement)
4. Y déployer la stack complète : Wazuh Manager + Indexer + Dashboard, Suricata, TheHive + Cassandra + Elasticsearch, Cortex, Ollama, AI SOC Bot
5. Y créer un HPA (auto-scaling)

Total : **26 ressources Kubernetes en une seule commande.**

### 6.3 Déployer un client avec ressources personnalisées

```bash
# Gros client — plus de RAM
./k8s/deploy-tenant.sh --tenant-name hopital-abc \
    --wazuh-ram 2Gi \
    --indexer-ram 4Gi \
    --thehive-ram 2Gi \
    --ollama-model llama3

# Petit client / startup — sans bot IA
./k8s/deploy-tenant.sh --tenant-name startup-test --no-bot
```

> **Attention RAM** : sur le cluster local de 10 Go, **un seul tenant dédié saturera le cluster** (la stack complète demande ~6-8 Go). En production réelle, chaque tenant tournerait sur son propre cluster K8s ou sur un cluster avec plus de nœuds.

### 6.4 Vérifier le déploiement avant de l'appliquer

```bash
# Mode dry-run : génère les YAML sans les appliquer
./k8s/deploy-tenant.sh --tenant-name demo --dry-run

# Les fichiers générés sont dans /tmp/pfe-tenant-demo/
ls -la /tmp/pfe-tenant-demo/
# 10 fichiers YAML : namespace-rbac-netpol, indexer, manager, dashboard,
#   suricata, thehive-stack, cortex, ollama, ai-soc-bot, hpa
```

### 6.5 Suivre l'état du nouveau tenant

```bash
TENANT=banque-xyz
kubectl get pods -n tenant-${TENANT} -w

# Tout doit passer en Running 1/1 en ~10-15 minutes
```

### 6.6 Supprimer un tenant (avec ses données)

```bash
./k8s/deploy-tenant.sh --tenant-name banque-xyz --delete
# Le script demandera de taper "SUPPRIMER" pour confirmer
```

### 6.7 Liste des paramètres du script

| Paramètre | Défaut | Description |
|---|---|---|
| `--tenant-name` | *(obligatoire)* | Nom du client (sera normalisé en minuscules) |
| `--wazuh-ram` | `1024Mi` | RAM Wazuh Manager |
| `--indexer-ram` | `2Gi` | RAM Wazuh Indexer |
| `--thehive-ram` | `1024Mi` | RAM TheHive |
| `--ollama-model` | `tinyllama` | Modèle IA (peut être `llama3`, `mistral`, etc.) |
| `--no-bot` | activé | Désactive le bot IA SOC |
| `--storage-class` | `standard` | StorageClass K8s pour les volumes |
| `--dry-run` | désactivé | Génère les YAML sans les appliquer |
| `--delete` | désactivé | Supprime le tenant et ses données |

---

## 7. Scénario C — Tester la résilience (auto-healing)

> Démontre que Kubernetes **redémarre automatiquement** un composant qui crash, sans intervention humaine.

### 7.1 Tuer le processus principal de Wazuh

```bash
# Terminal 1 : surveillance temps réel
kubectl get pod wazuh-manager-master-0 -n wazuh -w

# Terminal 2 : entrer dans le pod et tuer le cœur de Wazuh
kubectl exec -it wazuh-manager-master-0 -n wazuh -- bash
# Dans le shell du pod :
pkill -9 ossec-analysisd
exit
```

**Ce qu'il se passe** :
- La Liveness probe (`tcp:1515`) constate la perte de service après ~30 secondes
- K8s `kill` le pod, l'événement `Killing` apparaît
- Le StatefulSet recrée immédiatement le pod
- Le pod repasse en `Running 1/1` après ~60-90 secondes

### 7.2 Supprimer brutalement le pod TheHive

```bash
kubectl delete pod -l app=thehive -n soc-tools

# K8s recrée le pod via le Deployment
kubectl get pods -n soc-tools -l app=thehive -w
# Statut : Terminating → ContainerCreating → Init → PodInitializing → Running
```

---

## 8. Scénario D — Tester l'auto-scaling (HPA)

> Démontre que Kubernetes **multiplie les copies** de Wazuh Manager en cas de charge.

### 8.1 Voir l'HPA en action

```bash
# Terminal 1
kubectl get hpa -n wazuh -w
# Affiche : NAME, TARGETS (X%/80%), MIN/MAX/REPLICAS
```

### 8.2 Provoquer une charge CPU artificielle

```bash
# Terminal 2 : entrer dans le pod et stresser le CPU
kubectl exec -it wazuh-manager-master-0 -n wazuh -- bash
# Dans le pod :
yes > /dev/null &
yes > /dev/null &
yes > /dev/null &

# Quitter le pod (les processus continuent à tourner)
exit
```

### 8.3 Observer le scale-up

Dans le Terminal 1, après ~30 secondes :
```
NAME           REFERENCE                    TARGETS    MINPODS   MAXPODS   REPLICAS
wazuh-master   StatefulSet/wazuh-master     150%/80%   1         2         2
```

K8s a automatiquement créé un deuxième replica.

### 8.4 Arrêter la charge

```bash
kubectl exec -it wazuh-manager-master-0 -n wazuh -- pkill yes
# Le HPA va revenir à 1 replica après ~5 minutes (cooldown anti-flapping)
```

---

## 9. Accès aux interfaces web

> Toutes les interfaces sont accessibles via `kubectl port-forward`. Lancer chaque commande dans un terminal séparé.

| Service | Commande | URL navigateur | Login par défaut |
|---|---|---|---|
| **Wazuh Dashboard** | `kubectl port-forward svc/dashboard -n wazuh 5601:443` | https://localhost:5601 | `admin` / mot de passe dans `wazuh-kubernetes/wazuh/secrets/dashboard-cred-secret.yaml` |
| **TheHive** | `kubectl port-forward svc/thehive -n soc-tools 9000:9000` | http://localhost:9000 | `admin@thehive.local` / `secret` |
| **Cortex** | `kubectl port-forward svc/cortex -n soc-tools 9001:9001` | http://localhost:9001 | À créer au premier lancement (voir 10.4) |
| **Ollama API** | `kubectl port-forward svc/ollama -n soc-tools 11434:11434` | http://localhost:11434 | Pas d'auth (interne) |
| **MinIO** | `kubectl port-forward svc/thehive-minio-console -n soc-tools 9090:9001` | http://localhost:9090 | `admin` / `minioadmin` |

> Le Wazuh Dashboard utilise un certificat auto-signé : le navigateur affichera un avertissement, cliquer sur **Avancé → Continuer**.

---

## 10. Dépannage rapide — les vrais pièges

### 10.1 Après un long arrêt, des pods restent en `Error` ou `Completed`

**Symptôme** : après `minikube stop` + `start`, certains pods n'arrivent pas à redémarrer proprement.

**Cause** : sandboxes Kubernetes corrompues, volumes verrouillés, ou états sticky de la session précédente.

**Solution** :
```bash
# Force-supprimer chaque pod bloqué — son contrôleur le recréera
kubectl delete pod NOM_DU_POD -n NAMESPACE --force --grace-period=0

# Ou en masse pour un namespace
kubectl get pods -n soc-tools --no-headers | awk '$3!="Running"{print $1}' | xargs -r kubectl delete pod -n soc-tools --force --grace-period=0
```

### 10.2 Les pods restent bloqués en `ContainerCreating` pendant > 5 minutes

**Symptôme** : les images sont déjà téléchargées localement, mais kubelet semble bloqué.

**Cause** : cri-dockerd (le shim entre kubelet et Docker) est dans un état zombie après le redémarrage. Aussi : Docker Hub limite les pulls anonymes (100 / 6 h).

**Solution** :
```bash
# 1. Patcher les workloads pour ne pas re-vérifier les images
kubectl patch deployment ollama -n soc-tools \
  --type='json' -p='[{"op":"replace","path":"/spec/template/spec/containers/0/imagePullPolicy","value":"IfNotPresent"}]'

kubectl patch daemonset suricata -n wazuh \
  --type='json' -p='[{"op":"replace","path":"/spec/template/spec/containers/0/imagePullPolicy","value":"IfNotPresent"}]'

# 2. Redémarrer le shim cri-dockerd à l'intérieur de Minikube
minikube ssh -p pfe-wazuh -- "sudo systemctl restart cri-docker.service"

# 3. Force-supprimer les pods bloqués pour qu'ils soient recréés
kubectl delete pod -l app=ollama -n soc-tools --force --grace-period=0
kubectl delete pod -l app=suricata -n wazuh --force --grace-period=0
```

### 10.3 OOM (Out Of Memory) — le cluster freeze ou crash

**Symptôme** : le PC devient lent, `kubectl` répond `TLS handshake timeout`, `minikube status` affiche `apiserver: Stopped`.

**Cause** : la stack a dépassé les 10 Go de l'enveloppe Minikube.

**Solution** :
```bash
# 1. Identifier les processus Java qui mangent de la RAM (depuis l'hôte)
ps aux --sort=-rss | grep -E "java|elastic" | head -10

# 2. Si un pod tiers (autre projet, ou tentative de déploiement raté) consomme trop, le tuer
kill -9 <PID>

# 3. Attendre que kube-apiserver redémarre (kubelet le fait automatiquement)
# Vérifier : minikube status -p pfe-wazuh

# 4. Retirer le composant fautif via kubectl dès que l'API revient
kubectl delete deployment NOM_DU_POD_FAUTIF -n NAMESPACE
```

**Prévention** : ne jamais ajouter de service Java supplémentaire sans en retirer un autre. Le budget de 10 Go est totalement consommé par la stack actuelle.

### 10.4 Cortex — "database needs upgrade" → erreur de migration

**Symptôme** : à l'écran d'accueil de Cortex, cliquer "Update Database" donne une erreur dans les logs :
```
illegal_argument_exception: request [/cortex_6] contains unrecognized parameter: [include_type_name]
```

**Cause** : Cortex 3.1.7 envoie le paramètre `include_type_name=false` (compatible Elasticsearch 7.x) mais le chart Helm `thehive-1.0.4` déploie Elasticsearch 9.x où ce paramètre n'existe plus.

**Solutions possibles** :

| Option | Effort | Coût RAM | Recommandé pour |
|---|---|---|---|
| **A. Désactiver Cortex** : `kubectl scale deployment cortex -n soc-tools --replicas=0` | Faible | -400 Mi | Démo PFE (Cortex n'est pas sur le chemin critique) |
| **B. Déployer un ES 7.x dédié** (`k8s/cortex-elasticsearch.yaml`) | Moyen | +900 Mi (sature le cluster local) | Production avec >32 Go de RAM |
| **C. Pointer Cortex vers `wazuh-indexer`** (OpenSearch 1.x = ES 7.10 fork) | Élevé (TLS+auth) | 0 Mi | Compromis pour démo avancée |

Sur le cluster local de 10 Go, **l'option A est la seule viable**.

### 10.5 Le bot IA SOC dit `Ollama: timed out`

**Cause** : `tinyllama` sur CPU peut prendre 2 à 5 minutes par alerte. Le timeout par défaut est 300 sec.

**Solution** :
- C'est normal sous charge.
- Vérifier qu'Ollama est `Running` : `kubectl get pods -n soc-tools -l app=ollama`
- En cas de blocage prolongé, redémarrer : `kubectl rollout restart deployment/ollama -n soc-tools`

### 10.6 Le bot IA dit `TheHive: Connection refused`

**Cause** : TheHive n'est pas encore prêt (Cassandra met 5-10 min à initialiser).

**Solution** :
```bash
kubectl get pods -n soc-tools -l app=thehive
# Attendre que ce soit 1/1 Running
```

### 10.7 Wazuh Dashboard inaccessible (TLS error / certificat expiré)

**Cause** : les certificats générés au déploiement initial peuvent expirer après 1 an.

**Solution** :
```bash
cd ~/Desktop/PFE/wazuh-kubernetes/wazuh/certs/indexer_cluster
./generate_certs.sh
cd ~/Desktop/PFE/wazuh-kubernetes/wazuh/certs/dashboard_http
./generate_certs.sh

cd ~/Desktop/PFE/wazuh-kubernetes
kubectl delete secret indexer-certs dashboard-certs -n wazuh
kubectl apply -k wazuh/
```

---

## 11. Annexes — identifiants, ports, URLs

### 11.1 Comptes par défaut

| Service | Login | Mot de passe |
|---|---|---|
| Wazuh Dashboard | `admin` | voir `wazuh-kubernetes/wazuh/secrets/dashboard-cred-secret.yaml` (variable `password`) |
| Wazuh API | `wazuh-wui` | `wazuh-wui` |
| TheHive | `admin@thehive.local` | `secret` (à changer au premier login) |
| Cortex | À créer au premier lancement | À créer au premier lancement |
| MinIO | `admin` | `minioadmin` |

### 11.2 Ports internes (services ClusterIP)

| Service | Namespace | Port |
|---|---|---|
| `wazuh` | wazuh | 1515 (registration), 55000 (API) |
| `wazuh-workers` | wazuh | 1514 (logs agents) |
| `dashboard` | wazuh | 5601 |
| `indexer` | wazuh | 9200 |
| `thehive` | soc-tools | 9000 |
| `cortex` | soc-tools | 9001 |
| `ollama` | soc-tools | 11434 |
| `thehive-cassandra` | soc-tools | 9042 |
| `thehive-elasticsearch` | soc-tools | 9200 |

### 11.3 Inventaire des fichiers clés

```
PFE/
├── 00_*.md à 08_*.md       Documentation pédagogique sprint par sprint
├── guide.md                Guide pédagogique (analogies, concepts)
├── GUIDE_FONCTIONNEL.md    CE FICHIER (scénarios opérationnels)
├── k8s/
│   ├── rbac-policies.yaml          ServiceAccounts + Roles + Bindings
│   ├── network-policies.yaml       9 NetworkPolicies (Zero Trust)
│   ├── thehive-values.yaml         Configuration Helm de TheHive
│   ├── cortex-deployment.yaml      Cortex (POC)
│   ├── cortex-elasticsearch.yaml   ES 7.x dédié (option B, hors budget local)
│   ├── ollama-deployment.yaml      Moteur IA
│   ├── ai-soc-bot-deployment.yaml  Bot SOC N1/N2
│   ├── custom-w2thive.py           Pont Wazuh → TheHive
│   ├── custom-w2thive              Wrapper shell du pont
│   └── deploy-tenant.sh            Script multi-tenant (~600 lignes)
└── wazuh-kubernetes/
    └── wazuh/
        ├── kustomization.yml       Point d'entrée pour `kubectl apply -k`
        ├── certs/                  Scripts de génération TLS
        ├── secrets/                Secrets K8s (mots de passe)
        ├── indexer_stack/          Indexer + Dashboard
        ├── wazuh_managers/         StatefulSet Manager
        └── suricata-daemonset.yaml DaemonSet Suricata
```

### 11.4 Commandes de référence rapide

```bash
# Démarrer le cluster
minikube start -p pfe-wazuh --memory=10240 --cpus=4

# Voir tous les pods
kubectl get pods -A | grep -v kube-system

# Logs du bot IA
kubectl logs -l app=ai-soc-bot -n soc-tools -f

# Lancer une attaque test
sudo nmap -sS -A 10.244.0.0/16

# Ajouter un nouveau client
./k8s/deploy-tenant.sh --tenant-name <nom>

# Arrêter le cluster (préserve les données)
minikube stop -p pfe-wazuh
```
