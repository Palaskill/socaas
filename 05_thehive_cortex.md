# Sprint 5 : TheHive & Cortex (DevSecOps SOAR)

## 1. Introduction
Ce Sprint représente le passage à l'échelle SOC (Security Operations Center). Un SIEM comme Wazuh génère beaucoup d'alertes. Si on demande à un humain de de les lire une par une, il finira par tomber d'épuisement. 
L'outil **TheHive** automatise l'analyse en transformant les alertes de Suricata/Wazuh en "Cases" (dossiers structurés).
**Cortex** est le "cerveau analytique" de TheHive : il peut exécuter des modules d'analyse (Analyzers) sur des observables (IP, hash de fichier, URL) pour enrichir automatiquement les alertes avec de la Threat Intelligence.

## 2. Déploiement : L'Épreuve de la RAM
Déployer l'écosystème TheHive complet (avec ses dépendances *Cassandra* et *Elasticsearch*) nécessite habituellement entre 8Go et 16Go dédiés rien qu'à cette tâche. 
Puisque ton Minikube tout entier fait 10Go, il a fallu "hacker" le déploiement.
J'ai rédigé un fichier `thehive-values.yaml` sur mesure qui a infligé un bridage d'austérité brutal sur le cluster :
- **Cassandra JVM** : Limitée de force à `1024Mo`.
- **Elasticsearch JVM** : Limitée de force à `512Mo`.

## 3. L'intégration Wazuh -> TheHive (Le Traducteur Python & RBAC TheHive 5)
L'intégration "Brute" par Webhook ne fonctionne pas nativement car TheHive requiert une authentification stricte et un formatage précis des "Cases".
Le pont de communication a été fabriqué en deux étapes clés de cybersécurité :
1. **L'autorisation (TheHive RBAC)** : Création d'une organisation dédiée `SOC` et d'un utilsateur-bot (Type `Service`, Profile `Analyst`) dans TheHive pour générer un Token cryptographique (API Key).
2. **Le Traduteur Python** : Injection d'un script Python customisé (`custom-w2thive.py`) directement dans le pod `wazuh-manager-master-0` (dans `/var/ossec/integrations/`). Ce script intercepte les alertes de Suricata niveau 3+, les reformate en spécifications d'Alertes TheHive 5, et les pousse en HTTP authentifié vers `http://thehive.soc-tools.../api/v1/alert`.

## 4. Déploiement de Cortex (Moteur d'Analyse)

### 4.1 Qu'est-ce que Cortex ?
Cortex est au SOC ce qu'un laboratoire d'analyse est à un hôpital :
- **TheHive** = le médecin urgentiste (il reçoit les alertes et ouvre un dossier)
- **Cortex** = le laboratoire (il analyse les prélèvements : IP suspectes, fichiers malveillants, URLs dangereuses)

Cortex propose des "Analyzers" (modules d'analyse) comme :
- **VirusTotal** : Vérifie si un fichier/IP est connu comme malveillant
- **AbuseIPDB** : Vérifie la réputation d'une IP
- **MaxMind GeoIP** : Localise géographiquement une IP

### 4.2 Architecture POC
Pour notre laboratoire à 10Go de RAM, Cortex partage l'Elasticsearch de TheHive au lieu d'en lancer un deuxième :

```
TheHive ←→ Cortex (partagent le même Elasticsearch)
   ↑             
   |
Wazuh Manager (pousse les alertes)
```

### 4.3 Commandes de Déploiement
```bash
# Déploiement du Cortex ultra-light (512Mi max, JVM à 256Mo)
kubectl apply -f k8s/cortex-deployment.yaml

# Vérification
kubectl get pods -n soc-tools -l app=cortex
```

**Contenu du manifest `k8s/cortex-deployment.yaml` :**
- Image : `thehiveproject/cortex:3.1.7`
- Mémoire : 256Mi request / 512Mi limit (POC ultra-light)
- JVM : `-Xms256m -Xmx256m`
- Elasticsearch : Réutilise `thehive-elasticsearch-master:9200`
- ServiceAccount : `soc-tools-sa` (RBAC K8s)
- Probes : Liveness et Readiness sur `/api/status:9001`

### 4.4 Configuration TheHive ↔ Cortex
Pour connecter TheHive à Cortex dans l'interface :
1. Accède à TheHive (`http://localhost:9000`)
2. Va dans **Admin → Platform Management → Cortex**
3. Clique **Add Cortex server**
4. Renseigne l'URL interne : `http://cortex:9001`
5. Génère une API Key dans Cortex (via l'interface `http://localhost:9001`) et colle-la

## 5. Est-ce viable en production ?
Absolument pas ! 🚨
Ce profil correspond à un "Proof-Of-Concept" (POC) exclusif au PFE. En production réelle :
- Cassandra nécessiterait 4-8Go de RAM dédiés
- Cortex aurait besoin de 2-4Go avec ses propres instances Elasticsearch
- TheHive tournerait en cluster HA (haute disponibilité) avec 3+ nœuds

## 6. Comment tester ?
*(Note: l'initialisation des bases de données ultra-bridées sous Kubernetes peut prendre entre 5 et 10 minutes).*

### Test TheHive
Dès que `kubectl get pods -n soc-tools` affiche TheHive en `Running 1/1` :
1. Fais un port-forward pour accéder à l'interface TheHive :
   ```bash
   kubectl port-forward svc/thehive -n soc-tools 9000:9000
   ```
2. Va sur ton navigateur : `http://localhost:9000`
3. Les informations par défaut de TheHive sont souvent `admin@thehive.local / secret` ou dépendent du mot de passe initial.
4. Lance un nouveau scan hargneux via `Nmap` sur le réseau.
5. Sur TheHive, une nouvelle case devrait apparaître magiquement dans tes dossiers en cours !

### Test Cortex
```bash
# Port-forward Cortex
kubectl port-forward svc/cortex -n soc-tools 9001:9001

# Vérifier que le service répond
curl http://localhost:9001/api/status
# Sortie attendue : {"versions":{"Cortex":"3.1.7",...},"status":"OK"}
```
Ensuite dans ton navigateur, accède à `http://localhost:9001` pour créer l'utilisateur initial et configurer les Analyzers.

## 7. Fichiers de Référence
- `k8s/thehive-values.yaml` : Configuration Helm TheHive POC
- `k8s/cortex-deployment.yaml` : Deployment + Service Cortex
- `k8s/custom-w2thive.py` : Script d'intégration Wazuh → TheHive
- `k8s/custom-w2thive` : Wrapper shell pour le script
