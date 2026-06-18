# Sprint 8 : Intégration Finale & Plan du Rapport PFE

> Ce fichier contient deux parties :
> - **Partie A** — la validation d'intégration de bout en bout (tests E2E, inventaire final).
> - **Partie B** — le **plan de rédaction du rapport PFE** suivant la **structure classique tunisienne** en 4 chapitres (organisme d'accueil → étude de l'existant → besoins → conception UML → réalisation), ainsi que la liste des diagrammes UML à produire.

---

# PARTIE A — Intégration & Tests End-to-End

## A.1 Résultats des Tests de Santé

| # | Composant | Test | Résultat |
|---|---|---|---|
| A | **Wazuh Manager** | API REST → token JWT | ✅ PASS |
| B | **Wazuh Indexer** | Cluster health check | ✅ PASS |
| C | **TheHive 4.1.24** | API status (HTTP 401 = auth protégée) | ✅ PASS |
| D | **Cortex 3.1.7** | API `/api/status` → version 3.1.7 | ✅ PASS |
| E | **cortex-elasticsearch** | ES 7.17.12 — `_cluster/health` (partagé Cortex + TheHive 4) | ✅ PASS |
| F | **Ollama** | API `/api/tags` → `qwen2:1.5b` | ✅ PASS |
| G | **AI SOC Bot** | Pipeline N1 (LLM) + N2 (templated) → enrichissement TheHive | ✅ PASS |
| H | **deploy-tenant.sh** | Dry-run → 10 manifests, 26 ressources K8s | ✅ PASS |

## A.2 Test de la Chaîne Complète (Scénario d'Attaque)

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
  [3] TheHive 4 (Deployment, namespace soc-tools)
       → Reçoit l'alerte via POST /api/alert  (API v0, sans préfixe /v1)
       → Crée une alerte avec titre, description, sévérité
       ↓
  [4] AI SOC Bot (Deployment, namespace soc-tools)
       → Poll TheHive toutes les 15 secondes (POST /api/alert/_search)
       → Détecte la nouvelle alerte non analysée (déduplication 5 min)
       ↓
  [5] Ollama / qwen2:1.5b (Deployment, namespace soc-tools)
       → Phase N1 (Triage, LLM JSON strict) : VRAI/FAUX POSITIF + urgence + MITRE
       → Phase N2 (si Vrai Positif) : RCA déterministe (playbook par type d'attaque)
       ↓
  [6] TheHive 4 (mise à jour)
       → PATCH /api/alert/{id} : description enrichie (N1 + N2 + observables)
       → L'analyste humain prend la décision finale
```

## A.3 Inventaire Final de la Plateforme

**10 pods** répartis sur **2 namespaces applicatifs** sécurisés (`wazuh`, `soc-tools`) :

| Namespace | Pod | Rôle | RAM (limit) |
|---|---|---|---|
| `wazuh` | wazuh-manager-master-0 | SIEM : collecte et corrélation | 1 Gi |
| `wazuh` | wazuh-indexer-0 | Stockage des logs (OpenSearch) | 3 Gi |
| `wazuh` | wazuh-dashboard | Interface web Wazuh | 512 Mi |
| `wazuh` | suricata | IDS réseau (DaemonSet) | 256 Mi |
| `soc-tools` | thehive4 | Gestion de cas (SOAR) — TheHive 4.1.24 | 1.28 Gi |
| `soc-tools` | thehive4-cassandra-0 | Base de données graph (JanusGraph) | 1.5 Gi |
| `soc-tools` | cortex-elasticsearch | Index partagé Cortex + TheHive 4 (ES 7.17.12) | 1.28 Gi |
| `soc-tools` | cortex | Moteur d'analyse (Analyzers) | 512 Mi |
| `soc-tools` | ollama | Moteur IA (LLM qwen2:1.5b) | 2.2 Gi |
| `soc-tools` | ai-soc-bot | Bot SOC N1 (LLM) + N2 (templated) | 128 Mi |

> **Évolution vs TheHive 5** : la migration vers TheHive 4 (cf. `05_thehive_cortex.md` § 2) a **supprimé 2 pods** (plus de `thehive-minio`, plus de `thehive-elasticsearch` dédié). TheHive 4 réutilise `cortex-elasticsearch` (isolation par préfixe d'index : `thehive*` vs `cortex_*`), d'où **10 pods** au lieu de 11.

**Sécurité** : 9 NetworkPolicies (Zero Trust) + 3 ServiceAccounts (RBAC, un par namespace).

## A.4 Résilience face au flood / DDoS (anti « self-DoS » du pipeline IA)

### A.4.1 Le problème : le pipeline d'analyse comme amplificateur du DDoS

Le bot IA analyse **chaque alerte une par une avec le LLM** (`qwen2:1.5b` sur CPU, ~30 s à 2 min par alerte). Or une attaque par **déni de service (DDoS)** ou un scan massif génèrent **des milliers d'alertes quasi identiques en quelques secondes**.

Sans garde-fou, l'attaquant n'a pas besoin de faire tomber le service surveillé : **il fait tomber la couche d'analyse SOC elle-même**. Le flot d'alertes sature Ollama, le backlog grossit plus vite qu'il ne se vide, et le cluster (budget 12 Go) part en `OOMKilled`. **Le propre pipeline IA devient l'amplificateur du DDoS** — l'objectif de l'attaque (épuisement des ressources) est atteint *via* notre outil de défense.

La déduplication initiale (clé `titre + IP source`) ne suffit pas : un **DDoS distribué** provient de centaines d'IP différentes → chaque clé est unique → aucun filtrage.

### A.4.2 La solution : défense en profondeur sur deux niveaux

**Niveau 1 — Corrélation/agrégation côté Wazuh (`local_rules.xml`).**
Une **règle de fréquence** corrèle un grand nombre d'alertes Suricata de base (rule `86601`) en **UNE seule** alerte agrégée de haut niveau :

| Règle | Condition | Niveau | MITRE |
|---|---|---|---|
| `100100` | > 100 alertes Suricata en 60 s | 12 | T1498 (Network DoS) |
| `100101` | > 500 alertes Suricata en 60 s (campagne soutenue) | 14 | T1498 |

C'est la manière standard dont un vrai SIEM gère un flood : la corrélation résout le problème **à la source**, en offrant à l'analyste un signal clair (« DDoS détecté : 8 000 événements en 60 s ») au lieu de 8 000 lignes.

Déploiement de la règle (le répertoire de règles utilisateur est `/var/ossec/etc/rules`) :
```bash
kubectl cp wazuh-kubernetes/wazuh/wazuh_managers/wazuh_conf/local_rules.xml \
  wazuh/wazuh-manager-master-0:/var/ossec/etc/rules/local_rules.xml
kubectl exec wazuh-manager-master-0 -n wazuh -- \
  chown root:wazuh /var/ossec/etc/rules/local_rules.xml
kubectl exec wazuh-manager-master-0 -n wazuh -- \
  /var/ossec/bin/wazuh-control restart
```

**Niveau 2 — Back-pressure côté bot IA (`ai-soc-bot.py`).**
Comme c'est le bot qui déclenche l'appel LLM coûteux, c'est lui qui doit être protégé contre sa propre surcharge. Trois mécanismes :

1. **Dédup par signature IP-agnostique** — une clé de signature « sans les nombres/IP » collapse les floods **distribués** que la dédup exacte laisse passer (au-delà de `SIG_FLOOD_THRESHOLD` occurrences/fenêtre, on ignore).
2. **Mode flood** — si le débit d'alertes dépasse `FLOOD_THRESHOLD` sur la fenêtre glissante, le bot bascule **tout le triage en heuristique déterministe** (le fallback existant) : **zéro appel LLM** tant que dure le pic. Les alertes sont quand même enrichies (verdict, urgence, MITRE), juste sans le LLM.
3. **Budget LLM borné + disjoncteur** — au plus `MAX_LLM_PER_CYCLE` appels LLM par cycle de poll ; et après `CB_FAIL_THRESHOLD` échecs Ollama consécutifs, un *circuit breaker* coupe les appels pendant `CB_COOLDOWN_SEC`.

**Effet combiné** : le niveau 1 réduit le volume à la source ; le niveau 2 garantit que, même si un flood passe, **la couche LLM ne devient jamais le goulot qui fait OOM le cluster**. Le pipeline dégrade gracieusement (heuristique) au lieu de s'effondrer.

### A.4.3 Paramètres de réglage (variables d'environnement du bot)

| Variable | Défaut | Rôle |
|---|---|---|
| `FLOOD_WINDOW_SEC` | 60 | Largeur de la fenêtre glissante de mesure du débit |
| `FLOOD_THRESHOLD` | 30 | Débit d'alertes au-delà duquel on passe en mode flood (heuristique) |
| `SIG_FLOOD_THRESHOLD` | 15 | Occurrences d'une même signature avant collapse (flood distribué) |
| `MAX_LLM_PER_CYCLE` | 5 | Budget d'appels LLM par cycle de poll |
| `CB_FAIL_THRESHOLD` | 3 | Échecs Ollama consécutifs avant ouverture du disjoncteur |
| `CB_COOLDOWN_SEC` | 120 | Durée d'ouverture du disjoncteur |

### A.4.4 Scénario de démonstration (soutenance)

1. Lancer un flood : `sudo nmap -sS -p- --min-rate 5000 10.244.0.0/16` (ou `hping3` en SYN flood).
2. **Wazuh** : la règle `100100` lève **une** alerte agrégée « Flood réseau / DDoS détecté ».
3. **Logs du bot** : apparition de `🌊 FLOOD` / `🌊 Flood collapsé` et `⚙️ Triage heuristique (flood) — pipeline LLM préservé`.
4. **TheHive** : les alertes portent le bandeau « ⚠️ Mode anti-flood actif ».
5. **`kubectl top pods -n soc-tools`** : Ollama **reste stable**, le cluster **ne part pas en OOM** — la démonstration prouve que le pipeline résiste à sa propre surcharge.

> **À mettre en avant devant le jury** : c'est précisément la critique « en cas de DDoS, je ne dois pas faire tomber mon propre système » — ici on montre que le système **détecte, corrèle et dégrade gracieusement** au lieu de s'auto-saturer.

---

# PARTIE B — Plan du Rapport PFE (Structure Classique Tunisienne)

> **Principe** : 4 chapitres suivant le fil *organisme d'accueil → étude de l'existant → besoins (fonctionnels / non fonctionnels) → conception UML → réalisation*. Tout le travail technique (anciens « sprints ») est **réparti par composant dans le Chapitre 4 (Réalisation)**, et non plus organisé sprint par sprint.

## Pages liminaires
1. Page de garde (établissement, intitulé du PFE, étudiant, encadrants, année universitaire 2025-2026)
2. Dédicaces
3. Remerciements
4. Résumé / Abstract / ملخص (trilingue, avec mots-clés : SIEM, Cloud-Native, Kubernetes, SOC, IA)
5. Table des matières
6. Liste des figures
7. Liste des tableaux
8. Liste des abréviations et acronymes

## Introduction générale
- Contexte : la cybersécurité en environnement cloud-native
- Problématique : SIEM monolithique vs distribué ; surcharge du triage SOC manuel
- Objectifs du PFE
- Méthodologie de travail (Scrum, brièvement)
- Annonce du plan

---

## Chapitre 1 — Cadre général du projet
- 1.1 Introduction
- 1.2 Présentation de l'organisme d'accueil
- 1.3 Étude de l'existant
  - 1.3.1 Les SIEM traditionnels (Splunk, ELK/Elastic SIEM, Wazuh on-premise)
  - 1.3.2 Les approches de réponse à incident (SOAR) et de threat intelligence
  - 1.3.3 Tableau comparatif des solutions du marché
- 1.4 Critique de l'existant (coût, scalabilité, single point of failure, charge humaine du triage N1/N2)
- 1.5 Solution proposée : un SIEM cloud-native distribué, résilient et augmenté par l'IA
- 1.6 Méthodologie de travail (Scrum : rôles, sprints, backlog) et environnement (contrainte 16 Go / budget Minikube 12 Go)
- 1.7 Conclusion

## Chapitre 2 — Analyse et spécification des besoins
- 2.1 Introduction
- 2.2 Besoins fonctionnels
  - Collecte et corrélation des événements de sécurité (Wazuh)
  - Détection d'intrusion réseau (Suricata)
  - Gestion des incidents / cas (TheHive)
  - Enrichissement Threat Intelligence (Cortex)
  - Triage et investigation automatisés par IA (SOC N1/N2)
  - Déploiement multi-tenant isolé (modèle MSSP)
- 2.3 Besoins non fonctionnels
  - Résilience (auto-healing, auto-scaling)
  - Résilience du pipeline d'analyse face aux floods / DDoS (le SOC ne doit pas s'auto-saturer)
  - Sécurité (Zero-Trust, RBAC, NetworkPolicies, isolation par namespace)
  - Performance et sobriété des ressources (CPU-only, faible RAM)
  - Confidentialité (IA 100 % locale, aucune donnée ne quitte le cluster)
- 2.4 Identification des acteurs (Analyste SOC, Administrateur plateforme, Attaquant, Bot IA)
- 2.5 Diagramme de cas d'utilisation global (+ raffinements par acteur)
- 2.6 Conclusion

## Chapitre 3 — Conception
- 3.1 Introduction
- 3.2 Architecture globale de la plateforme (vue cloud-native Kubernetes)
- 3.3 Conception détaillée (diagrammes UML — cf. § B-suivant)
  - Diagramme de déploiement
  - Diagramme de composants
  - Diagrammes de séquence (chaîne de détection, pipeline IA SOC)
  - Diagramme de classes (scripts `custom-w2thive.py` et `ai-soc-bot.py`)
- 3.4 Choix technologiques justifiés (Wazuh vs alternatives, Suricata vs Snort, TheHive 4 vs 5, Ollama/LLM local)
- 3.5 Modèle de sécurité (RBAC, NetworkPolicies Zero-Trust)
- 3.6 Modèle multi-tenant (Shared Platform vs Dedicated Instance)
- 3.7 Conclusion

## Chapitre 4 — Réalisation
- 4.1 Introduction
- 4.2 Environnement de travail
  - 4.2.1 Environnement matériel (Ryzen 7, 16 Go RAM, SSD)
  - 4.2.2 Environnement logiciel (Docker, Minikube, kubectl, Helm, Ollama, Python)
- 4.3 Mise en place de l'infrastructure Kubernetes (namespaces, RBAC, NetworkPolicies)
- 4.4 Déploiement et résilience de Wazuh (Manager, Indexer, Dashboard, probes, HPA)
- 4.5 Détection réseau avec Suricata (DaemonSet, pont `eve.json` → Wazuh)
- 4.6 Plateforme SOAR : TheHive 4 + Cortex
  - 4.6.1 Architecture (Cassandra + cortex-elasticsearch partagé)
  - 4.6.2 Migration TheHive 5 → TheHive 4 (décision d'ingénierie argumentée)
  - 4.6.3 Pont Wazuh → TheHive (`custom-w2thive.py`)
- 4.7 Module d'Intelligence Artificielle SOC
  - 4.7.1 Le défi de l'IA sans GPU (Ollama + qwen2:1.5b sur CPU)
  - 4.7.2 Triage N1 (LLM, sortie JSON stricte) + knowledge base Suricata
  - 4.7.3 Investigation N2 (RCA déterministe par playbook) + extraction d'observables + MITRE ATT&CK
- 4.8 Industrialisation multi-tenant (`deploy-tenant.sh`, modèle MSSP)
- 4.9 Tests et validation
  - 4.9.1 Tests unitaires par composant (cf. Partie A.1)
  - 4.9.2 Test d'intégration de la chaîne E2E (scénario nmap, cf. Partie A.2)
  - 4.9.3 Inventaire de la plateforme déployée (cf. Partie A.3)
  - 4.9.4 Captures d'écran (Dashboard Wazuh, alerte TheHive enrichie par l'IA)
  - 4.9.5 Test de résilience face au flood / DDoS (corrélation Wazuh + back-pressure du bot, cf. Partie A.4)
- 4.10 Conclusion

## Conclusion générale et perspectives
- Bilan des objectifs atteints (matrice besoins → réalisations)
- Limites du POC (CPU-only, single-node, latence d'inférence)
- Perspectives : GPU pour l'IA, mTLS inter-pods, GitOps (ArgoCD), multi-cluster, Secrets Manager (Vault)

## Bibliographie / Nétographie

## Annexes
- A. Fichiers YAML complets
- B. Scripts Python (`custom-w2thive.py`, `ai-soc-bot.py`)
- C. Commandes Kubernetes de référence
- D. Glossaire (cf. Partie C)

---

# PARTIE C — Diagrammes UML à réaliser (pour le Chapitre 3)

> C'est le point le plus attendu par un jury tunisien et le plus à renforcer dans ce projet : le travail technique est solide mais doit être **formalisé en UML**. Liste des diagrammes à produire (outils suggérés : draw.io, PlantUML, StarUML, Lucidchart).

| # | Diagramme | Contenu à modéliser | Où l'utiliser |
|---|---|---|---|
| 1 | **Cas d'utilisation** (global) | Acteurs : Analyste SOC, Administrateur, Attaquant, Bot IA. Cas : consulter les alertes, gérer un incident, lancer une analyse Cortex, déployer un tenant, simuler une attaque, triage/investigation auto. | Ch. 2 (Besoins) |
| 2 | **Cas d'utilisation raffiné** (Analyste SOC) | « Traiter une alerte enrichie », « promouvoir une alerte en case », « lancer un analyzer ». | Ch. 2 |
| 3 | **Diagramme de déploiement** | Cluster Minikube → 2 namespaces (`wazuh`, `soc-tools`) → nœuds/pods, services, volumes (PVC), et les flux réseau autorisés (NetworkPolicies). | Ch. 3 (Conception) |
| 4 | **Diagramme de composants** | Les briques (Suricata, Wazuh Manager/Indexer/Dashboard, TheHive 4, Cassandra, cortex-elasticsearch, Cortex, Ollama, Bot IA) avec leurs interfaces (REST/API, `eve.json`, DNS interne). | Ch. 3 |
| 5 | **Diagramme de séquence — Chaîne de détection** | nmap → Suricata → Wazuh → `custom-w2thive.py` → `POST /api/alert` → TheHive. | Ch. 3 |
| 6 | **Diagramme de séquence — Pipeline IA SOC** | Bot poll TheHive → KB Suricata → N1 (appel Ollama, JSON) → floor de sévérité → N2 templated → extraction IoC → `PATCH /api/alert/{id}`. | Ch. 3 / Ch. 4.7 |
| 7 | **Diagramme de classes** | Modélisation des scripts Python : `custom-w2thive.py` (mapping Wazuh→TheHive) et `ai-soc-bot.py` (KB, validation N1, build_n2_templated, extract_iocs, update_alert). | Ch. 3 |
| 8 | **Diagramme d'activité** | Logique de décision du bot : duplicat ? → flood (signature/débit) ? → mode LLM **ou** heuristique (back-pressure) → N1 → vrai positif ? → N2 → PATCH. Inclut les branches fallback heuristique et disjoncteur Ollama. | Ch. 4.7 / 4.9.5 |
| 9 | **Diagramme de cas d'utilisation — Multi-tenant** (optionnel) | Administrateur MSSP : créer / supprimer un tenant isolé, dry-run. | Ch. 4.8 |

> **Conseil de cohérence** : le diagramme de séquence n°6 doit refléter la réalité du code — **N1 est généré par le LLM**, mais **N2 est déterministe (templated par type d'attaque)**, pas un appel LLM. Ne pas modéliser un second appel Ollama pour le N2.

---

# PARTIE D — Glossaire

| Terme | Définition |
|---|---|
| **SIEM** | Security Information and Event Management — collecte et corrélation d'événements de sécurité |
| **SOAR** | Security Orchestration, Automation and Response — automatisation de la réponse aux incidents |
| **IDS** | Intrusion Detection System — détection d'intrusions réseau |
| **SOC** | Security Operations Center — centre opérationnel de sécurité |
| **SOC N1** | Niveau 1 (Triage) — filtrage initial : vrai/faux positif |
| **SOC N2** | Niveau 2 (Investigation) — analyse approfondie et RCA |
| **RCA** | Root Cause Analysis — analyse de la cause racine d'un incident |
| **RBAC** | Role-Based Access Control — contrôle d'accès basé sur les rôles |
| **NetworkPolicy** | Règle K8s de filtrage réseau entre pods (firewall L3/L4) |
| **Zero Trust** | « Ne jamais faire confiance, toujours vérifier » |
| **LLM** | Large Language Model — modèle de langage (ici `qwen2:1.5b`, exécuté en local sur CPU) |
| **HPA** | Horizontal Pod Autoscaler — auto-scaling horizontal K8s |
| **DaemonSet** | Objet K8s déployant un pod sur chaque nœud du cluster |
| **StatefulSet** | Objet K8s pour applications avec état (bases de données) |
| **ConfigMap** | Objet K8s pour injecter configuration ou code dans les pods |
| **MITRE ATT&CK** | Référentiel de techniques d'attaque (ex. T1046 scan réseau, T1110 brute force) |
| **MSSP** | Managed Security Service Provider — fournisseur SOC externalisé |
| **Multi-tenant** | Architecture servant plusieurs clients isolés sur une même plateforme |
| **AGPLv3** | Licence open-source forte utilisée par TheHive 4 (pas de licence d'essai ni de bridage) |
| **JanusGraph** | Moteur de stockage graph de TheHive 4 (backend Cassandra + Elasticsearch) |

---

## Inventaire des fichiers du projet

### Documentation (fichiers MD)
| Fichier | Contenu |
|---|---|
| `00_architecture_et_contexte.md` | Cadrage, architecture cible |
| `01_kubernetes_infrastructure.md` | K8s + RBAC + NetworkPolicies |
| `02_wazuh_deployment.md` | Wazuh Manager, Indexer, Dashboard |
| `03_autoscaling_autohealing.md` | HPA, probes, auto-healing |
| `04_suricata_integration.md` | Suricata IDS en DaemonSet |
| `05_thehive_cortex.md` | TheHive 4 + Cortex (SOAR) |
| `05b_dashboard_reporting_bonus.md` | Dashboard & reporting |
| `06_ia_soc_module.md` | Module IA SOC N1/N2 + RCA |
| `07_dedicated_deployment_script.md` | Script multi-tenant dédié |
| `08_integration_finale_rapport.md` | Ce fichier (E2E + plan de rapport) |
| `guide.md` | Guide pédagogique (concepts, analogies) |
| `GUIDE_FONCTIONNEL.md` | Guide opérationnel (scénarios) |

### Manifests & scripts K8s (`k8s/`)
| Fichier | Rôle |
|---|---|
| `rbac-policies.yaml` | ServiceAccounts, Roles, RoleBindings |
| `network-policies.yaml` | Zero Trust inter-namespaces (9 règles) |
| `thehive4-stack.yaml` | TheHive 4.1.24 + Cassandra + lien Cortex |
| `cortex-deployment.yaml` | Cortex 3.1.7 |
| `cortex-elasticsearch.yaml` | ES 7.17.12 partagé (Cortex + TheHive 4), PVC |
| `bootstrap-cortex.sh` | Bootstrap superadmin Cortex |
| `ollama-deployment.yaml` | Ollama + qwen2:1.5b |
| `ai-soc-bot-deployment.yaml` | ConfigMap + Deployment du bot IA SOC |
| `ai-soc-bot.py` | Script SOC N1/N2 (version locale) |
| `custom-w2thive.py` | Intégration Wazuh → TheHive (`POST /api/alert`) |
| `custom-w2thive` | Wrapper shell du pont |
| `deploy-tenant.sh` | Script multi-tenant (~1200 lignes) |

### Infrastructure Wazuh (`wazuh-kubernetes/`)
Certificats, secrets, indexer stack, manager StatefulSets — déploiement via `kubectl apply -k wazuh/`.
