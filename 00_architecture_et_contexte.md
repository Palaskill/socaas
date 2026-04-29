# Sprint 0 : Cadrage et Environnement

## Présentation du Projet
Déploiement réparti et résilient de Wazuh dans un environnement Cloud-Native, intégrant Suricata (IDS), TheHive & Cortex (SOAR/CTI), et un module d'Intelligence Artificielle pour automatiser la détection et l'analyse SOC de niveau 1 et 2.

## Choix des Outils
- **Orchestration :** Kubernetes (Minikube ou Kind pour le développement local)
- **SIEM :** Wazuh (Manager, Indexer, Dashboard) via Helm
- **IDS :** Suricata (déployé en tant que DaemonSet k8s)
- **SOAR & CTI :** TheHive et Cortex
- **IA / ML :** Module custom (Python/LLM/ML) pour l'analyse des logs, le RCA et les recommandations SOC.

## Architecture Cible (Ébauche)

```mermaid
graph TD
    subgraph K8s Cluster
        Suricata[Suricata IDS] -->|Alertes Réseau| WazuhManager
        WazuhAgents[Wazuh Agents] -->|Logs et Systèmes| WazuhManager
        
        WazuhManager[Wazuh Manager] --> WazuhIndexer[(Wazuh Indexer/DB)]
        WazuhDashboard[Wazuh Dashboard UI] --> WazuhIndexer
        
        WazuhManager -->|Webhooks & API| TheHive[TheHive - Case Management]
        TheHive <--> Cortex[Cortex - Analyse et Threat Intel]
        
        WazuhIndexer --> IA_Module[Module IA SOC N1/N2]
        IA_Module -->|Recommandations RCA sans actions| TheHive
    end
```

## Prérequis Machine (Validés)
- **OS :** Linux Ubuntu 22.04
- **CPU :** AMD Ryzen 7 (8 cœurs) -> *Excellent pour le multiprocessing (Kubernetes, IA).*
- **RAM :** 16 Go -> *Suffisant, mais attention : Wazuh Indexer et TheHive sont gourmands en mémoire (Java). Il faudra optimiser les allocations (ex: limiter la JVM de l'Indexer à 2-3 Go).*
- **Stockage :** 300 Go SSD -> *Parfait pour les I/O rapides requises par la base de données de logs.*
