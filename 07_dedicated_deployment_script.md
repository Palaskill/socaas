# Sprint 8 : Script de Déploiement Dédié (Multi-Tenant Isolé)

## 1. Introduction

### Pourquoi ce Sprint est essentiel ?
Dans le monde réel de la cybersécurité, un fournisseur MSSP (Managed Security Service Provider) propose sa plateforme SIEM à plusieurs clients. Il existe deux modèles d'architecture :

1. **Shared Platform** (plateforme partagée) — C'est ce qu'on a construit dans les Sprints 1-7 : tous les clients utilisent les mêmes composants Wazuh/TheHive, isolés uniquement par des groupes d'agents.

2. **Dedicated Instance** (instance dédiée) — Chaque client a sa **propre** stack SIEM complète, totalement isolée : son propre Wazuh, son propre TheHive, sa propre IA. C'est plus coûteux, mais certains clients (banques, hôpitaux, défense) l'exigent pour des raisons réglementaires.

**Ce Sprint** automatise le modèle 2 : un script Bash qui déploie une instance SIEM complète et isolée pour n'importe quel nouveau client en une seule commande.

### Analogie
Imagine un immeuble de bureaux :
- **Shared Platform** = Co-working : tout le monde partage le même open space, mais chacun a son bureau cloisonné.
- **Dedicated Instance** = Bureau privatif : le client a son propre étage avec sa propre porte d'entrée, ses propres caméras de surveillance, son propre gardien.

## 2. Architecture du Déploiement Dédié

```
┌─────────────────────────────────────────────────────────────┐
│                    Cluster Kubernetes                        │
│                                                             │
│  ┌──────────────────────┐  ┌──────────────────────────────┐ │
│  │ Shared Platform      │  │ Tenant Dédié : banque-xyz    │ │
│  │ (Sprints 1-7)        │  │ namespace: tenant-banque-xyz │ │
│  │                      │  │                              │ │
│  │ ns: wazuh            │  │ ┌──────────┐ ┌───────────┐  │ │
│  │   Wazuh Manager  ●   │  │ │ Wazuh    │ │ TheHive   │  │ │
│  │   Wazuh Indexer  ●   │  │ │ Manager  │ │ +Cassandra│  │ │
│  │   Dashboard      ●   │  │ │ Indexer  │ │ +ES       │  │ │
│  │   Suricata       ●   │  │ │ Dashboard│ │           │  │ │
│  │                      │  │ └──────────┘ └───────────┘  │ │
│  │ ns: soc-tools        │  │ ┌──────────┐ ┌───────────┐  │ │
│  │   TheHive        ●   │  │ │ Suricata │ │ Cortex    │  │ │
│  │   Cortex         ●   │  │ │ IDS      │ │           │  │ │
│  │   Ollama         ●   │  │ └──────────┘ └───────────┘  │ │
│  │   AI SOC Bot     ●   │  │ ┌──────────┐ ┌───────────┐  │ │
│  │                      │  │ │ Ollama   │ │ AI SOC    │  │ │
│  │ RBAC + NetworkPol.   │  │ │ (LLM)   │ │ Bot N1/N2 │  │ │
│  └──────────────────────┘  │ └──────────┘ └───────────┘  │ │
│                            │ RBAC + NetworkPolicies      │ │
│                            └──────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
```

Chaque tenant dédié reçoit automatiquement :
- **Son propre namespace** Kubernetes
- **Son propre RBAC** (ServiceAccount isolé)
- **Ses propres NetworkPolicies** (Zero Trust — aucun trafic entre tenants)
- **Sa propre stack complète** : Wazuh + Suricata + TheHive + Cortex + Ollama + AI Bot
- **Son propre HPA** (auto-scaling)

## 3. Le Script `deploy-tenant.sh`

### 3.1 Usage de base
```bash
# Déployer un tenant avec les paramètres par défaut
./k8s/deploy-tenant.sh --tenant-name banque-xyz

# Personnaliser les ressources (pour un gros client)
./k8s/deploy-tenant.sh --tenant-name hopital-abc \
    --wazuh-ram 2Gi \
    --indexer-ram 4Gi \
    --thehive-ram 2Gi \
    --ollama-model llama3

# Sans le bot IA (économie de ressources)
./k8s/deploy-tenant.sh --tenant-name startup-test --no-bot

# Voir les manifests YAML générés sans les appliquer (dry-run)
./k8s/deploy-tenant.sh --tenant-name demo --dry-run

# Supprimer un tenant et toutes ses données
./k8s/deploy-tenant.sh --tenant-name banque-xyz --delete
```

### 3.2 Paramètres disponibles

| Paramètre | Défaut | Description |
|---|---|---|
| `--tenant-name` | *(obligatoire)* | Nom du client (ex: banque-xyz) |
| `--wazuh-ram` | 1024Mi | RAM allouée au Wazuh Manager |
| `--indexer-ram` | 2Gi | RAM allouée au Wazuh Indexer |
| `--thehive-ram` | 1024Mi | RAM allouée à TheHive |
| `--ollama-model` | tinyllama | Modèle IA pour le module SOC |
| `--no-bot` | *(activé)* | Désactive le bot IA SOC |
| `--storage-class` | standard | StorageClass K8s pour les volumes |
| `--dry-run` | *(désactivé)* | Génère sans appliquer |
| `--delete` | *(désactivé)* | Supprime le tenant |

### 3.3 Ce que le script génère

Le script produit **10 fichiers YAML** dans un dossier temporaire, puis les applique dans l'ordre :

| # | Fichier | Contenu |
|---|---|---|
| 01 | `namespace-rbac-netpol.yaml` | Namespace + ServiceAccount + Role + NetworkPolicies |
| 02 | `wazuh-indexer.yaml` | StatefulSet + Service Indexer (OpenSearch) |
| 03 | `wazuh-manager.yaml` | StatefulSet + Service Manager (avec probes) |
| 04 | `wazuh-dashboard.yaml` | Deployment + Service NodePort |
| 05 | `suricata.yaml` | DaemonSet IDS (hostNetwork) |
| 06 | `thehive-stack.yaml` | Elasticsearch + Cassandra + TheHive |
| 07 | `cortex.yaml` | Deployment + Service Cortex |
| 08 | `ollama.yaml` | Deployment + Service (télécharge le modèle au boot) |
| 09 | `ai-soc-bot.yaml` | ConfigMap (script Python) + Deployment |
| 10 | `hpa.yaml` | HorizontalPodAutoscaler (CPU 80%) |

### 3.4 Sécurité intégrée

Chaque tenant déployé reçoit automatiquement :
- **RBAC** : Un ServiceAccount dédié avec le principe du moindre privilège (lecture seule sur pods/services)
- **NetworkPolicies** : Deny-all par défaut (Zero Trust) + autorisation du trafic interne uniquement
- **Isolation de données** : Chaque composant a ses propres PersistentVolumeClaims

## 4. Comment tester

### Test 1 : Dry-Run (pas de déploiement réel)
```bash
# Génère les manifests sans les appliquer
./k8s/deploy-tenant.sh --tenant-name test-soutenance --dry-run

# Vérifie que K8s accepte les fichiers générés
kubectl apply --dry-run=client -f /tmp/pfe-tenant-test-soutenance/
```
**Sortie attendue** : 26 resources "created (dry run)" sans erreur.

### Test 2 : Déploiement réel
```bash
# ⚠️ Nécessite suffisamment de RAM (ajouter des nœuds en production)
./k8s/deploy-tenant.sh --tenant-name demo-pfe

# Vérifier les pods
kubectl get pods -n tenant-demo-pfe

# Vérifier l'isolation RBAC
kubectl get sa,roles,rolebindings -n tenant-demo-pfe

# Vérifier les NetworkPolicies
kubectl get networkpolicies -n tenant-demo-pfe
```

### Test 3 : Suppression
```bash
./k8s/deploy-tenant.sh --tenant-name demo-pfe --delete
# Il te demandera de taper "SUPPRIMER" pour confirmer
```

## 5. Erreurs courantes

| Erreur | Cause | Solution |
|---|---|---|
| `OOMKilled` | Pas assez de RAM dans le cluster | Réduire les valeurs (ex: `--wazuh-ram 512Mi`) ou ajouter des nœuds |
| `Pending` (PVC) | Pas de StorageClass `standard` | Vérifier `kubectl get sc` et adapter avec `--storage-class` |
| `ImagePullBackOff` | Internet lent / image Docker introuvable | Vérifier la connexion et les noms d'images |
| `CrashLoopBackOff` sur Cassandra | JVM trop petite | Augmenter `--thehive-ram` (minimum 1Gi idéalement) |

## 6. Perspective Production

En production réelle, ce script serait amélioré avec :
- **Helm Charts** au lieu de templates Bash (meilleure gestion des valeurs)
- **Ansible/Terraform** pour le provisioning des nœuds K8s
- **GitOps (ArgoCD/Flux)** pour la gestion déclarative des tenants
- **Secrets Manager** (Vault) au lieu de clés API en clair dans les manifests
- **Multi-cluster** : un cluster K8s par tenant au lieu d'un namespace par tenant

## 7. Fichiers de Référence
- `k8s/deploy-tenant.sh` : Le script principal (~600 lignes)
