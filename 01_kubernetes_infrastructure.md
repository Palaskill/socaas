# Sprint 1 : Infrastructure Kubernetes de base

## 1. Introduction
Avant de déployer notre SIEM (Wazuh), nous devons préparer le terrain : notre cluster Kubernetes. Kubernetes (souvent abrégé "K8s") est l'orchestrateur qui va gérer tous nos conteneurs (microservices). 

**Concepts Clés :**
- **Minikube** : Une version compacte de Kubernetes faite pour le développement local.
- **Namespaces** : Des cloisons virtuelles (comme les pièces d'une maison) pour bien ranger nos applications au lieu de tout mettre dans la même pièce.
- **RBAC (Role-Based Access Control)** : Le système de badge de sécurité. Il définit *qui* a le droit de faire *quoi* dans le cluster.
- **NetworkPolicies** : Le système de portes coupe-feu. Il définit *qui* a le droit de communiquer avec *qui* au niveau réseau.

## 2. Allocation des Ressources (CRITIQUE)
Ta machine possède **16 Go de RAM** et **8 cœurs CPU**. C'est amplement suffisant, mais comme Wazuh, Elasticsearch (l'indexer) et TheHive sont gourmands en Java, nous ne devons pas tout donner à Kubernetes, sinon ta machine Ubuntu va "freezer" (planter par manque de mémoire).
Nous allons donc allouer **10 Go de RAM** et **4 cœurs CPU** au cluster, en laissant le reste pour ton système d'exploitation.

## 3. Commandes de Mise en Œuvre

### Étape A : Démarrer le Cluster K8s
*Note : Tu as déjà un profil Minikube nommé `pfe-wazuh`, nous allons le réutiliser avec les bonnes limites de mémoire.*
```bash
# Démarrer Minikube avec des ressources optimisées pour ton PC
minikube start -p pfe-wazuh --memory=10240 --cpus=4
```

### Étape B : Création des Namespaces
```bash
# On crée un espace pour la plateforme de sécurité (le SIEM)
kubectl create namespace wazuh

# On crée un espace pour les outils SOC (TheHive, Cortex)
kubectl create namespace soc-tools

# On crée un espace pour notre Intelligence Artificielle
kubectl create namespace ai-module
```

### Étape C : RBAC (Contrôle d'Accès)
Le RBAC fonctionne comme un système de badges dans un immeuble de bureaux :
- **ServiceAccount** = Le badge lui-même (identité du composant)
- **Role** = Les autorisations inscrites sur le badge (quelles portes il peut ouvrir)
- **RoleBinding** = L'attribution du badge à une personne

Pour notre projet, chaque namespace a son propre badge avec des permissions limitées au strict nécessaire (**principe du moindre privilège**). Par exemple, le ServiceAccount `wazuh-sa` dans le namespace `wazuh` ne peut **que** lire les pods, services et configmaps de son propre namespace — il ne peut rien toucher dans `soc-tools`.

```bash
# Appliquer les règles RBAC (3 ServiceAccounts + 3 Roles + 3 RoleBindings)
kubectl apply -f k8s/rbac-policies.yaml
```

**Contenu du fichier `k8s/rbac-policies.yaml` :**
- `wazuh-sa` (namespace wazuh) : Lecture pods/services/configmaps/secrets + logs
- `soc-tools-sa` (namespace soc-tools) : Lecture pods/services/configmaps + logs
- `ai-module-sa` (namespace ai-module) : Lecture pods/services/configmaps

### Étape D : NetworkPolicies (Pare-feu Réseau)
Les NetworkPolicies fonctionnent comme un système de portes coupe-feu dans un bâtiment :
- **Default Deny** = Toutes les portes sont fermées par défaut (Zero Trust)
- **Allow Rules** = On n'ouvre QUE les portes dont on a besoin

Notre architecture réseau autorise uniquement les flux suivants :

```
┌─────────────────────────────────────────────────────┐
│  Flux autorisés (tout le reste est BLOQUÉ) :        │
│                                                     │
│  wazuh ←→ wazuh         (interne)                   │
│  soc-tools ←→ soc-tools (interne)                   │
│  ai-module ←→ ai-module (interne)                   │
│                                                     │
│  soc-tools → wazuh      (ports 55000, 1515)         │
│  wazuh → soc-tools      (port 9000 / TheHive)       │
│  ai-module → soc-tools  (ports 9000, 11434)          │
└─────────────────────────────────────────────────────┘
```

```bash
# Appliquer les NetworkPolicies (9 règles : 3 deny + 3 allow internes + 3 allow inter-ns)
kubectl apply -f k8s/network-policies.yaml
```

### Étape E : Vérification (Test de l'état du cluster)
```bash
# Vérifier que les nœuds sont prêts ("Ready")
kubectl get nodes

# Vérifier que les espaces sont bien créés
kubectl get namespaces

# Vérifier le RBAC (badges de sécurité)
kubectl get sa,roles,rolebindings -n wazuh
kubectl get sa,roles,rolebindings -n soc-tools
kubectl get sa,roles,rolebindings -n ai-module

# Vérifier les NetworkPolicies (pare-feu réseau)
kubectl get networkpolicies -A
```

**Sortie attendue :**
- 3 ServiceAccounts créés (`wazuh-sa`, `soc-tools-sa`, `ai-module-sa`)
- 3 Roles et 3 RoleBindings
- 9 NetworkPolicies réparties sur les 3 namespaces

## 4. Erreurs Courantes
- **Crash `OOMKilled` (Out Of Memory)** : Si tu alloues trop peu de mémoire (ex: 4 Go), les gros composants comme Wazuh Indexer vont s'arrêter brusquement. Avec 10 Go, nous sommes dans la zone de sécurité (safe zone).
- **Service introuvable** : Toujours bien préciser le namespace quand tu cherches un service (ex: `kubectl get pods -n wazuh`).
- **NetworkPolicy qui bloque un flux légitime** : Si après application des NetworkPolicies, un composant ne peut plus communiquer, vérifie que tu as bien un `allow` pour le bon namespace et le bon port. Commande de debug : `kubectl describe networkpolicy <nom> -n <namespace>`.
- **RBAC 403 Forbidden** : Si un pod reçoit une erreur 403, c'est que son ServiceAccount n'a pas les permissions nécessaires. Vérifie le Role associé.

## 5. Fichiers de Référence
- `k8s/rbac-policies.yaml` : Définitions RBAC complètes
- `k8s/network-policies.yaml` : Définitions NetworkPolicies complètes
