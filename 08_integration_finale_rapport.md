# Sprint 8 : Intégration Finale & Rapport PFE

## 1. Tests End-to-End (E2E)

### 1.1 Résultats des Tests de Santé
| # | Composant | Test | Résultat |
|---|---|---|---|
| A | **Wazuh Manager** | API REST → token JWT | ✅ PASS |
| B | **Wazuh Indexer** | Cluster health check | ✅ PASS |
| C | **TheHive** | API v1 status (HTTP 401 = auth protégée) | ✅ PASS |
| D | **Cortex** | API /api/status → version 3.1.7 | ✅ PASS |
| E | **Ollama** | API /api/tags → tinyllama:latest (637MB) | ✅ PASS |
| F | **AI SOC Bot** | Pipeline N1 → enrichissement TheHive | ✅ PASS |
| G | **deploy-tenant.sh** | Dry-run → 10 manifests, 26 resources K8s | ✅ PASS |

### 1.2 Test de la Chaîne Complète (Scénario d'Attaque)
```
Attaque Simulée (nmap)
       ↓
  [1] Suricata IDS (DaemonSet, namespace wazuh)
       → Détecte l'anomalie réseau
       → Écrit dans /var/log/suricata/eve.json
       ↓
  [2] Wazuh Manager (StatefulSet, namespace wazuh)
       → Lit les logs Suricata via ossec.conf
       → Génère une alerte Wazuh (rule level ≥ 3)
       → Déclenche l'intégrateur custom-w2thive.py
       ↓
  [3] TheHive (Deployment, namespace soc-tools)
       → Reçoit l'alerte via API v1 (POST /api/v1/alert)
       → Crée un dossier avec titre, description, sévérité
       ↓
  [4] AI SOC Bot (Deployment, namespace soc-tools)
       → Poll TheHive toutes les 15 secondes
       → Détecte la nouvelle alerte non analysée
       ↓
  [5] Ollama / TinyLlama (Deployment, namespace soc-tools)
       → Phase N1 (Triage) : VRAI/FAUX POSITIF + urgence
       → Phase N2 (si Vrai Positif) : RCA structuré
       ↓
  [6] TheHive (mise à jour)
       → Alerte enrichie avec analyse IA SOC N1/N2
       → L'analyste humain peut prendre la décision finale
```

### 1.3 Inventaire Final de la Plateforme

**11 pods** répartis sur **3 namespaces** sécurisés :

| Namespace | Pod | Rôle | RAM |
|---|---|---|---|
| `wazuh` | wazuh-manager-master-0 | SIEM : collecte et corrélation | 1Gi |
| `wazuh` | wazuh-indexer-0 | Stockage des logs (OpenSearch) | 3Gi |
| `wazuh` | wazuh-dashboard | Interface web Wazuh | 512Mi |
| `wazuh` | suricata | IDS réseau (DaemonSet) | 256Mi |
| `soc-tools` | thehive | Gestion de cas (SOAR) | 1Gi |
| `soc-tools` | thehive-cassandra-0 | Base de données TheHive | 1.5Gi |
| `soc-tools` | thehive-elasticsearch-master-0 | Index TheHive + Cortex | 1Gi |
| `soc-tools` | cortex | Moteur d'analyse (Analyzers) | 512Mi |
| `soc-tools` | ollama | Moteur IA (LLM TinyLlama) | 900Mi |
| `soc-tools` | ai-soc-bot | Bot SOC N1/N2 automatisé | 128Mi |
| `soc-tools` | thehive-minio | Stockage objet (S3) | 128Mi |

**Sécurité** : 9 NetworkPolicies (Zero Trust) + 7 ServiceAccounts (RBAC)

---

## 2. Structure du Rapport PFE

Voici un plan de rapport PFE structuré qui couvre l'ensemble du projet :

### Page de Garde
- Titre : "Déploiement réparti et résilient de Wazuh dans un environnement Cloud-Native"
- Sous-titre : "Intégration Suricata, TheHive, Cortex et module IA pour l'automatisation SOC"

### Table des Matières

### Chapitre 1 — Introduction Générale
- 1.1 Contexte : La cybersécurité en environnement Cloud-Native
- 1.2 Problématique : Pourquoi un SIEM distribué ?
- 1.3 Objectifs du PFE
- 1.4 Méthodologie (approche Agile/Scrum, sprints)

### Chapitre 2 — État de l'Art
- 2.1 Les SIEM : du monolithique au distribué (Splunk, ELK, Wazuh)
- 2.2 Kubernetes et la conteneurisation en cybersécurité
- 2.3 Les IDS/IPS : Suricata vs Snort
- 2.4 Les plateformes SOAR : TheHive, Cortex
- 2.5 L'IA appliquée au SOC : état des lieux et perspectives
- 2.6 Tableau comparatif des solutions

### Chapitre 3 — Architecture & Conception
- 3.1 Architecture globale (schéma de déploiement K8s)
- 3.2 Choix technologiques justifiés
- 3.3 Modèle de sécurité (RBAC, NetworkPolicies, Zero Trust)
- 3.4 Modèle multi-tenant (shared vs dedicated)
- 3.5 Pipeline de données : Suricata → Wazuh → TheHive → IA

### Chapitre 4 — Réalisation
- 4.1 Sprint 0 : Cadrage et environnement (Minikube, contraintes RAM)
- 4.2 Sprint 1 : Infrastructure K8s (namespaces, RBAC, NetworkPolicies)
- 4.3 Sprint 2 : Déploiement Wazuh (Manager, Indexer, Dashboard)
- 4.4 Sprint 3 : Résilience (HPA, probes, auto-healing)
- 4.5 Sprint 4 : Intégration Suricata IDS
- 4.6 Sprint 5 : TheHive & Cortex (SOAR + Threat Intelligence)
- 4.7 Sprint 6 : Module IA SOC (N1/N2, RCA structuré, LLM)
- 4.8 Sprint 7 : Script de déploiement dédié (multi-tenant)

### Chapitre 5 — Tests & Validation
- 5.1 Tests unitaires par composant
- 5.2 Tests d'intégration (chaîne E2E)
- 5.3 Test de charge (simulation d'attaque nmap)
- 5.4 Résultats et captures d'écran

### Chapitre 6 — Discussion & Perspectives
- 6.1 Bilan des objectifs atteints
- 6.2 Limites du POC (RAM, CPU-only pour l'IA, single-node)
- 6.3 Perspectives d'amélioration :
  - TLS/mTLS inter-pods
  - GPU pour le module IA
  - GitOps (ArgoCD)
  - Multi-cluster production
- 6.4 Recommandations pour une mise en production

### Conclusion Générale

### Annexes
- A. Fichiers YAML complets
- B. Scripts Python (custom-w2thive.py, ai-soc-bot.py)
- C. Commandes Kubernetes de référence
- D. Glossaire (SIEM, SOAR, IDS, RCA, SOC N1/N2, etc.)

### Bibliographie / Webographie

---

## 3. Fichiers du Projet (Inventaire Complet)

### Documentation (9 fichiers MD)
| Fichier | Sprint | Contenu |
|---|---|---|
| `00_architecture_et_contexte.md` | 0 | Cadrage, architecture cible |
| `01_kubernetes_infrastructure.md` | 1 | K8s + RBAC + NetworkPolicies |
| `02_wazuh_deployment.md` | 2 | Wazuh Manager, Indexer, Dashboard |
| `03_autoscaling_autohealing.md` | 3 | HPA, probes, auto-healing |
| `04_suricata_integration.md` | 4 | Suricata IDS en DaemonSet |
| `05_thehive_cortex.md` | 5 | TheHive + Cortex (SOAR) |
| `05b_dashboard_reporting_bonus.md` | Bonus | Dashboard & reporting |
| `06_ia_soc_module.md` | 6 | Module IA SOC N1/N2 + RCA |
| `07_dedicated_deployment_script.md` | 7 | Script multi-tenant dédié |
| `08_integration_finale_rapport.md` | 8 | Ce fichier (E2E + rapport) |

### Manifests K8s (répertoire `k8s/`)
| Fichier | Type | Rôle |
|---|---|---|
| `rbac-policies.yaml` | RBAC | ServiceAccounts, Roles, RoleBindings |
| `network-policies.yaml` | Security | Zero Trust inter-namespaces |
| `cortex-deployment.yaml` | Deployment | Cortex 3.1.7 |
| `ollama-deployment.yaml` | Deployment | Ollama + TinyLlama |
| `ai-soc-bot-deployment.yaml` | Deployment | ConfigMap + Bot IA SOC |
| `ai-soc-bot.py` | Python | Script SOC N1/N2 (local) |
| `thehive-values.yaml` | Helm | Valeurs TheHive POC |
| `custom-w2thive.py` | Python | Intégration Wazuh → TheHive |
| `custom-w2thive` | Shell | Wrapper du script |
| `deploy-tenant.sh` | Bash | Script multi-tenant (~600 lignes) |

### Infrastructure Wazuh (répertoire `wazuh-kubernetes/`)
- Certificates, Secrets, Indexer stack, Manager StatefulSets
- Kustomization pour le déploiement via `kubectl apply -k`

---

## 4. Glossaire (pour le rapport)

| Terme | Définition |
|---|---|
| **SIEM** | Security Information and Event Management — Plateforme de collecte et corrélation d'événements de sécurité |
| **SOAR** | Security Orchestration, Automation and Response — Automatisation de la réponse aux incidents |
| **IDS** | Intrusion Detection System — Système de détection d'intrusions réseau |
| **SOC** | Security Operations Center — Centre opérationnel de sécurité |
| **SOC N1** | Niveau 1 (Triage) — Filtrage initial : vrai/faux positif |
| **SOC N2** | Niveau 2 (Investigation) — Analyse approfondie et RCA |
| **RCA** | Root Cause Analysis — Analyse de la cause racine d'un incident |
| **RBAC** | Role-Based Access Control — Contrôle d'accès basé sur les rôles |
| **NetworkPolicy** | Règle K8s de filtrage réseau entre pods (firewall L3/L4) |
| **Zero Trust** | Modèle de sécurité "Ne jamais faire confiance, toujours vérifier" |
| **LLM** | Large Language Model — Modèle de langage (IA générative) |
| **HPA** | Horizontal Pod Autoscaler — Auto-scaling horizontal K8s |
| **DaemonSet** | Objet K8s déployant un pod sur chaque nœud du cluster |
| **StatefulSet** | Objet K8s pour applications avec état (bases de données) |
| **ConfigMap** | Objet K8s pour injecter de la configuration dans les pods |
| **MSSP** | Managed Security Service Provider — Fournisseur SOC externalisé |
| **Multi-tenant** | Architecture servant plusieurs clients sur une même plateforme |
