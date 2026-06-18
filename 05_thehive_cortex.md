# Sprint 5 : TheHive & Cortex (DevSecOps SOAR)

## 1. Introduction
Ce Sprint représente le passage à l'échelle SOC (Security Operations Center). Un SIEM comme Wazuh génère beaucoup d'alertes. Si on demande à un humain de de les lire une par une, il finira par tomber d'épuisement. 
L'outil **TheHive** automatise l'analyse en transformant les alertes de Suricata/Wazuh en "Cases" (dossiers structurés).
**Cortex** est le "cerveau analytique" de TheHive : il peut exécuter des modules d'analyse (Analyzers) sur des observables (IP, hash de fichier, URL) pour enrichir automatiquement les alertes avec de la Threat Intelligence.

## 2. Déploiement : Pourquoi TheHive 4 (et pas TheHive 5)

> **Note (2026-05-07) — Migration TheHive 5 → TheHive 4** : la stack a tourné pendant ~2 semaines sur **TheHive 5.7.0** (chart Helm `thehive-1.0.4`). La licence d'essai Enterprise de 15 jours a expiré ; la plateforme s'est rabattue sur l'état `no-license` (cf. `/api/v1/license/current` qui renvoie `capabilities:[]`). En conséquence, **toutes les permissions sensibles ont été coupées**, y compris `manageAlert/update` qui permet au bot IA de PATCHer une alerte avec son enrichissement N1/N2. Aucune manipulation côté UI (régénération de clé, profils customs, sessions cookies) ne pouvait restaurer ce droit puisque le moteur de licence côté serveur le refusait.
>
> **Solution retenue** : retour sur **TheHive 4.1.24**, dernière version sous licence **AGPLv3 ouverte** (pré-rachat StrangeBee), sans concept de licence ni d'essai. TheHive 4 utilise Cassandra + Elasticsearch comme TheHive 5, mais avec un modèle RBAC plus simple (perm `manageAlert` unique au lieu de la décomposition `manageAlert/create` + `/update` + `/delete`).

### 2.1 Architecture du déploiement TheHive 4

Pour économiser ~1 Go de RAM, **TheHive 4 réutilise l'instance `cortex-elasticsearch`** (ES 7.17.12 dédiée) qui était déjà déployée pour Cortex. Pas de conflit : les deux services écrivent dans des **index séparés** (préfixes `cortex_*` et `thehive*`).

```
            ┌─────────────────────────────────────────┐
            │          cortex-elasticsearch           │
            │   (ES 7.17.12, single-node, PVC 5Gi)    │
            │                                         │
            │   index: cortex_6   →  Cortex            │
            │   index: thehive    →  TheHive 4         │
            └─────────────────────────────────────────┘
                       ▲                ▲
                       │                │
          ┌────────────┘                └─────────────┐
          │                                           │
   ┌──────┴────────┐                          ┌───────┴──────┐
   │   Cortex      │ ◀── analyzers ──         │  TheHive 4   │
   │   3.1.7       │                          │  4.1.24      │
   └───────────────┘                          └───────┬──────┘
                                                      │
                                              ┌───────┴──────────┐
                                              │  thehive4-       │
                                              │  cassandra       │
                                              │  (graph storage) │
                                              └──────────────────┘
```

### 2.2 Déploiement

```bash
# Désinstaller TheHive 5 si présent (sinon ignorer)
helm uninstall thehive -n soc-tools 2>/dev/null
kubectl delete pvc -n soc-tools data-thehive-cassandra-0 \
  data-thehive-elasticsearch-master-0 thehive-minio-0 2>/dev/null

# Déployer TheHive 4 + Cassandra (réutilise cortex-elasticsearch)
kubectl apply -f k8s/thehive4-stack.yaml

# Suivre le boot (le premier démarrage prend ~3 minutes : init schema JanusGraph + ES)
kubectl get pods -n soc-tools -w | grep -E "thehive4|cassandra"
```

Le manifest `k8s/thehive4-stack.yaml` contient :
- `thehive4-cassandra-data` : PVC 2 Gi (graph backend)
- `thehive4-cassandra` : StatefulSet Cassandra 3.11 (heap 1024 Mo, limit RAM 1.5 Gi)
- `thehive4-config` : ConfigMap avec `application.conf` (JanusGraph + Cortex connector inline)
- `thehive4-files` : PVC 1 Gi (attachments TheHive)
- `thehive4` : Deployment TheHive 4.1.24 (limit RAM 1.28 Gi, init containers `wait-cassandra` + `wait-elasticsearch`)
- `thehive` (Service) : ClusterIP exposé sur port 9000 — **nom volontairement identique à TheHive 5** pour que le bot et le wrapper Wazuh continuent à résoudre `http://thehive:9000` sans modification

### 2.3 Premier accès

Au premier démarrage, TheHive 4 **auto-initialise le schéma** et **crée automatiquement le compte admin par défaut** :
- login : `admin@thehive.local`
- password : `secret`

(contrairement à TheHive 5 où la chart Helm exige une étape de création manuelle — TheHive 4 est plus simple).

```bash
# Port-forward
kubectl port-forward svc/thehive -n soc-tools 9000:9000
# → http://localhost:9000  →  admin@thehive.local / secret
```

## 3. L'intégration Wazuh → TheHive 4 (Le Traducteur Python & RBAC TheHive 4)

L'intégration "Webhook brute" ne fonctionne pas nativement car TheHive requiert une authentification stricte et un formatage précis des alertes.
Le pont de communication a deux étapes clés :

1. **L'autorisation (TheHive RBAC)** : création d'une organisation `SOC` et d'un utilisateur-bot (`Type Service`, Profile `analyst`) qui génère une **API Key** (token Bearer). En TheHive 4 ce profile inclut nativement `manageAlert` (CRUD complet sur les alertes) — pas de licence à acheter, pas de scope à régler sur la clé.
2. **Le traducteur Python** : injection du script `custom-w2thive.py` dans le pod `wazuh-manager-master-0` (dans `/var/ossec/integrations/`). Ce script intercepte les alertes Wazuh niveau ≥ 3, les reformate au schéma `Alert` de TheHive, et les pousse en HTTP authentifié vers `http://thehive.soc-tools.../api/alert` (note : **pas** de préfixe `/v1` en TheHive 4).

### 3.1 Création de l'org SOC + utilisateur bot (commandes API)

Tu peux faire ça via l'UI (admin@thehive.local → Admin → Organisations / Users) **ou** en une commande API depuis n'importe quel pod du cluster :

```bash
# Variables
ADMIN_AUTH=$(printf 'admin@thehive.local:secret' | base64)
THEHIVE=http://thehive:9000

# 1. Créer l'organisation SOC
kubectl exec deploy/ai-soc-bot -n soc-tools -- python3 -c "
import urllib.request, json
urllib.request.urlopen(urllib.request.Request('$THEHIVE/api/v1/organisation',
    method='POST',
    data=json.dumps({'name':'SOC','description':'SOC PFE'}).encode(),
    headers={'Authorization':'Basic $ADMIN_AUTH','Content-Type':'application/json'}), timeout=10).read()
"

# 2. Créer le bot-utilisateur Service dans SOC
kubectl exec deploy/ai-soc-bot -n soc-tools -- python3 -c "
import urllib.request, json
urllib.request.urlopen(urllib.request.Request('$THEHIVE/api/v1/user',
    method='POST',
    data=json.dumps({'login':'wazuh@pfe.local','name':'Wazuh API Bot',
                     'profile':'analyst','organisation':'SOC','type':'service'}).encode(),
    headers={'Authorization':'Basic $ADMIN_AUTH','Content-Type':'application/json'}), timeout=10).read()
"

# 3. Générer une API Key non restreinte
kubectl exec deploy/ai-soc-bot -n soc-tools -- python3 -c "
import urllib.request
print(urllib.request.urlopen(urllib.request.Request(
    '$THEHIVE/api/v1/user/wazuh@pfe.local/key/renew', method='POST',
    headers={'Authorization':'Basic $ADMIN_AUTH'}), timeout=10).read().decode())
"
# → copier la clé renvoyée
```

> **Différence majeure vs TheHive 5** : en TheHive 4 il **n'y a pas de notion de "Restricted permissions" sur les API Keys**. Une clé hérite de toutes les permissions du profil de l'utilisateur. C'est la raison principale du downgrade.

### 3.2 Injection du script dans Wazuh

```bash
# Copier le traducteur dans le pod manager
kubectl cp k8s/custom-w2thive.py wazuh/wazuh-manager-master-0:/var/ossec/integrations/custom-w2thive.py
kubectl cp k8s/custom-w2thive    wazuh/wazuh-manager-master-0:/var/ossec/integrations/custom-w2thive
kubectl exec wazuh-manager-master-0 -n wazuh -- chmod 750 /var/ossec/integrations/custom-w2thive{,.py}
kubectl exec wazuh-manager-master-0 -n wazuh -- chown root:wazuh /var/ossec/integrations/custom-w2thive{,.py}
```

### 3.3 Bloc `<integration>` à ajouter dans `/var/ossec/etc/ossec.conf`

```xml
<integration>
  <name>custom-w2thive</name>
  <hook_url>http://thehive.soc-tools.svc.cluster.local:9000</hook_url>
  <api_key>COLLER_LA_CLE_API_GENEREE_EN_3.1</api_key>
  <level>3</level>
  <alert_format>json</alert_format>
</integration>
```

```bash
# Recharger Wazuh
kubectl exec wazuh-manager-master-0 -n wazuh -- /var/ossec/bin/wazuh-control restart
```

> Le script `custom-w2thive.py` a été **patché pour TheHive 4** : il appelle `POST /api/alert` (sans préfixe `/v1`). Le bot IA `ai-soc-bot.py` a été patché de la même manière (`POST /api/alert/_search` pour lister, `PATCH /api/alert/{id}` pour enrichir).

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
> **Note (2026-04-30) — Correction d'architecture #1** : l'idée initiale était de faire partager le même Elasticsearch entre TheHive 5 (chart Helm `thehive-1.0.4`) et Cortex pour économiser ~1Go de RAM. **Ce n'est pas viable** : la chart déploie `bitnamilegacy/elasticsearch:9.1.2` (ES 9.x), or **Cortex 3.1.7 ne parle que le protocole ES 7.x**. Solution alors retenue : déployer un Elasticsearch 7.17.12 dédié à Cortex (`cortex-elasticsearch`), single-node.
>
> **Note (2026-05-07) — Correction d'architecture #2** : suite au downgrade vers TheHive 4 (cf. §2), TheHive **réutilise désormais** `cortex-elasticsearch`. TheHive 4 est compatible ES 7.x donc plus de problème de version, et l'isolation se fait par **noms d'index** (préfixes `cortex_*` et `thehive*`). Économie : on évite de redéployer un 2e Elasticsearch.

```
                     ┌────────────────────────────────────────┐
                     │       cortex-elasticsearch              │
                     │       (ES 7.17.12, single-node)         │
                     │                                         │
                     │   index cortex_6  ───►  Cortex 3.1.7    │
                     │   index thehive   ───►  TheHive 4.1.24  │
                     └────────────────────────────────────────┘
                              ▲                ▲
                              │                │
                       ┌──────┘                └──────┐
                       │                              │
                ┌──────┴────────┐              ┌──────┴────────┐
                │   Cortex      │ ◀── analyzers│   TheHive 4   │
                │   3.1.7       │ ──── jobs──► │   (alertes,   │
                │               │              │    cases)     │
                └───────────────┘              └───────┬───────┘
                                                       ▲
                                                       │ POST /api/alert
                                                       │
                                              ┌────────┴───────────────┐
                                              │   Wazuh Manager        │
                                              │   (custom-w2thive.py)  │
                                              └────────────────────────┘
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
- Elasticsearch : `cortex-elasticsearch:9200` — instance ES 7.17.12 dédiée (cf. § 4.2). L'idée originale de partager l'ES de TheHive a dû être abandonnée pour cause d'incompatibilité de version.
- ServiceAccount : `soc-tools-sa` (RBAC K8s)
- Probes : Liveness et Readiness sur `/api/status:9001`

### 4.4 Bootstrap Cortex (création du superadmin initial)

Cortex 3.1.7 demande une initialisation manuelle au premier démarrage : migration du schéma ES, puis création du compte superadmin. **L'écran "Update Database" du Web UI est instable sur ce déploiement** (la maintenance UI tente d'utiliser les permissions implicites de l'utilisateur `init` qui sont révoquées dès qu'un compte existe). Utiliser le script dédié à la place :

```bash
# Bootstrap automatique (attend que les pods soient Ready, fait la migration, crée le superadmin)
./k8s/bootstrap-cortex.sh

# Identifiants par défaut : admin / thehive1234
# Pour personnaliser : ./k8s/bootstrap-cortex.sh monlogin monMotDePasse
```

Le script appelle :
1. `POST /api/maintenance/migrate` — crée l'index `cortex_6` dans cortex-elasticsearch
2. `POST /api/user` (anonyme, autorisé tant qu'aucun utilisateur n'existe) avec `password` inline — Cortex applique le mot de passe en interne malgré une réponse trompeuse `hasPassword:false`
3. `POST /api/login` — vérifie que la session fonctionne

> ⚠️ **Persistance** : `cortex-elasticsearch.yaml` utilise `emptyDir`, donc le compte superadmin est **perdu à chaque redémarrage du pod cortex-es**. Il faut relancer `bootstrap-cortex.sh` après tout `kubectl rollout restart` ou crash. Pour rendre ça permanent, remplacer `emptyDir: {}` par un PersistentVolumeClaim (cf. roadmap production).
>
> **Pourquoi pas le UI button "Update Database" ?** Cortex désactive l'authentification HTTP Basic (`auth.method.basic = false` dans `reference.conf`) ; seul le formulaire `POST /api/login` (cookie de session) fonctionne. La page de maintenance crée bien le superadmin mais l'écran post-création tente parfois d'appeler `/api/user/current` avant que la session ne soit établie, ce qui retourne l'erreur `user init not found`.

### 4.5 Configuration Cortex (organisation, utilisateurs, analyzers)

Cette section détaille étape par étape la configuration Cortex côté Web UI après le bootstrap. **Ordre obligatoire** : organisation → utilisateurs → analyzers → API key. Un raccourci serait de tout faire via l'API mais l'UI illustre mieux les concepts pour la soutenance.

#### 4.5.1 Accès et port-forward
```bash
kubectl port-forward svc/cortex -n soc-tools 9001:9001
```
Ouvre `http://localhost:9001` → connexion **`admin / thehive1234`** (les identifiants créés par le script de bootstrap).

> **Note importante** : `localhost:9001` ne fonctionne **que dans ton navigateur** grâce au tunnel `kubectl port-forward`. Côté pod TheHive, l'URL valide est `http://cortex:9001` (DNS Kubernetes interne) — ce détail compte pour la § 4.5.5.

#### 4.5.2 Création de l'organisation SOC
Une fois connecté en superadmin, le menu en haut affiche **Organizations / Users / Analyzers / Responders**.

1. **Organizations** → **+ Add Organization**
2. Champs :
   - **Name** : `SOC`
   - **Description** : `Security Operations Center — équipe d'analyse SOC du PFE`
   - **Status** : `Active`
3. **Save**

L'organisation `SOC` apparaît à côté de l'organisation par défaut `cortex` (cette dernière contient uniquement le superadmin et ne sert qu'à l'administration).

#### 4.5.3 Création des deux utilisateurs SOC

Cortex 3.x sépare strictement deux usages :
- Configurer/activer les analyzers → nécessite le rôle **`orgadmin`** + un mot de passe (login interactif)
- Lancer des analyses depuis TheHive → nécessite uniquement le rôle **`analyze`** + une **API Key** (pas de mot de passe)

**Pour respecter le principe du moindre privilège, on crée DEUX utilisateurs distincts** dans l'organisation SOC.

Clique sur l'organisation `SOC` puis **Users** → **+ Add user** deux fois :

| Utilisateur | Login | Roles | Authentification | Rôle dans le projet |
|---|---|---|---|---|
| Admin SOC | `socadmin` | `read`, `analyze`, **`orgadmin`** | Mot de passe (bouton **New password** sur la ligne) | Configurer les analyzers via l'UI |
| Bot TheHive | `thehive-integration` | `read`, `analyze` | API Key uniquement (bouton **🔑 New API Key** → **Reveal**) | Permettre à TheHive d'appeler Cortex |

**À retenir** : ne pas cocher `orgadmin` pour `thehive-integration` — un compte de service ne doit jamais pouvoir reconfigurer les analyzers de l'organisation. C'est une exigence DevSecOps de séparation des privilèges.

#### 4.5.4 Activation des analyzers (gotcha UI)

⚠️ **Piège majeur de l'UI Cortex 3.x** : le menu **Analyzers** dans la barre supérieure de navigation n'est **PAS** la page d'activation des analyzers — c'est la page d'**utilisation** (lancer une analyse sur un observable). Elle affiche `Analyzers (0)` même si le catalogue contient 268 définitions, parce que tu n'en as encore activé aucun pour ton organisation.

**La vraie page de configuration se trouve dans :**

1. **Déconnexion** du superadmin → reconnexion en tant que **`socadmin`** avec le mot de passe défini en § 4.5.3
2. Cliquer sur **📋 Organization** (en haut à droite, à côté de Responders) — **PAS** sur "Analyzers" !
3. Onglet **Analyzers** sous la page Organization → la liste des **268 analyzers** disponibles s'affiche, chacun avec un bouton **+ Enable** à droite

**Mental model** :
- *Analyzers* (top nav) = "Quels analyzers puis-je exécuter maintenant ?" (vue utilisation, par défaut vide)
- *Organization → Analyzers* (sous-onglet) = "Quels analyzers sont disponibles à activer ?" (catalogue d'administration)

**Analyzers recommandés à activer pour la démo** (sans clé API requise) :

| Analyzer | Fonction |
|---|---|
| `MaxMind_GeoIP_4_0` | Géolocalisation IP (pays / ville) |
| `Cyberprotect_ThreatScore_3_0` | Score de menace IP |
| `Abuse_Finder_3_0` | Trouve le contact abuse d'un domaine/IP |
| `CyberCrime-Tracker_1_0` | Vérifie une IP dans la base CyberCrime |
| `Mnemonic_pDNS_Public_3_0` | Lookups passifs DNS |

Pour chacun : **+ Enable** → garder les valeurs par défaut (TLP/PAP/cache) → **Save**.

Si tu disposes de clés API gratuites (VirusTotal, AbuseIPDB, etc.), tu peux activer en plus :
- `AbuseIPDB_1_0` (clé gratuite sur abuseipdb.com — 1000 req/jour)
- `VirusTotal_GetReport_3_1` (clé gratuite sur virustotal.com — 500 req/jour)

#### 4.5.5 Récupération de l'API Key Cortex (TheHive 4)

> **TheHive 4 vs TheHive 5** : dans TheHive 4 le serveur Cortex se déclare directement dans le fichier de configuration `application.conf` (config-as-code) **ou** via la page Admin → Cortex de l'UI. Pas de panneau "Connectors" comme en TheHive 5. Pour ce POC on choisit **config-as-code** : c'est versionné dans Git, ça survit aux redémarrages, et ça documente l'intégration au même endroit que le reste.

##### Étape 1 — Récupérer la clé Cortex

Toujours en `socadmin` côté Cortex :
1. **Organization** → **Users** → ligne `thehive-integration`
2. Bouton **🔑 New API Key** (ou **Reveal** si déjà générée) → **copier le token entier** (~32 caractères)

##### Étape 2 — Injecter la clé dans `thehive4-stack.yaml`

Le fichier contient un placeholder :

```hocon
cortex {
  servers = [
    {
      name = "cortex-local"
      url = "http://cortex:9001"
      auth { type = "bearer", key = "PLACEHOLDER_CORTEX_KEY" }
      ...
    }
  ]
}
```

Remplace `PLACEHOLDER_CORTEX_KEY` par la clé copiée à l'étape 1, puis recharge :

```bash
kubectl apply -f k8s/thehive4-stack.yaml
kubectl rollout restart deployment/thehive4 -n soc-tools
```

##### Étape 3 — Vérification

```bash
# Le statut Cortex doit être "OK" (au lieu de AUTH_ERROR avec le placeholder)
kubectl exec deploy/thehive4 -n soc-tools -- curl -s http://localhost:9000/api/status | python3 -m json.tool | grep -A 5 cortex
# {"connectors":{"cortex":{"enabled":true,"status":"OK","servers":[{"name":"cortex-local","status":"OK"}]}}}
```

**Pourquoi `cortex:9001` et non `localhost:9001` ?** L'URL est résolue **depuis l'intérieur du pod TheHive**, pas depuis ton navigateur :
- Pour le pod TheHive, `localhost` = sa propre boucle locale → personne n'écoute → connexion refusée
- Pour le pod TheHive, `cortex` = le **DNS Kubernetes interne** qui résolu vers le ClusterIP du Service `cortex` dans le namespace `soc-tools`

Le tunnel `kubectl port-forward` ne fonctionne qu'entre **ton laptop** et le cluster, pas entre les pods.

#### 4.5.6 Autorisation de l'organisation SOC dans TheHive 4

En TheHive 4 le serveur Cortex configuré dans `application.conf` est **automatiquement disponible pour toutes les organisations** (champ `includedTheHiveOrganisations = ["*"]`). Pas d'étape "cocher la case dans Organization" comme en TheHive 5.

Si tu veux restreindre l'accès Cortex à certaines orgs uniquement, modifie le ConfigMap :

```hocon
cortex {
  servers = [
    {
      name = "cortex-local"
      url = "http://cortex:9001"
      auth { type = "bearer", key = "..." }
      includedTheHiveOrganisations = ["SOC"]   # ← seul SOC peut l'utiliser
      excludedTheHiveOrganisations = []
    }
  ]
}
```

#### 4.5.7 Test d'intégration (case manuel)

**Test de bout en bout pour valider la chaîne TheHive → Cortex → cortex-elasticsearch → Analyzer :**

1. Dans l'organisation SOC de TheHive → **Cases** → **+ New case**
   - Title : `Test integration Cortex`
   - TLP / PAP : valeurs par défaut
   - **Save**
2. Dans la nouvelle case → onglet **Observables** → **+ Add Observable**
   - Type : `ip`
   - Value : `8.8.8.8`
   - **Save**
3. Cliquer sur l'observable créé → onglet **Analyzers**
4. Cocher `MaxMind_GeoIP_4_0` → **Run selected**
5. Au bout de ~5 secondes, le statut de l'analyzer passe à **success** avec un badge taxonomique coloré du type `MaxMind:Location="United States"`

Si le badge apparaît, la chaîne complète est validée :
**TheHive → cortex:9001 → cortex-elasticsearch (cortex_6) → conteneur MaxMind éphémère → résultat retourné à TheHive ✓**

Tu peux vérifier côté infrastructure :
```bash
# Compter les jobs Cortex
kubectl exec -n soc-tools deploy/cortex-elasticsearch -- curl -s "localhost:9200/cortex_6/_count?q=relations:job"
# {"count":1, ...}

# Logs Cortex pour voir l'exécution
kubectl logs -n soc-tools deploy/cortex --tail=20 | grep -iE "MaxMind|job"
```

#### 4.5.8 Persistance des données Cortex (PVC)

Toute la configuration ci-dessus (organisation SOC, utilisateurs `socadmin` et `thehive-integration`, API Key, analyzers activés) est stockée dans l'index `cortex_6` sur `cortex-elasticsearch`. Pour que cette configuration **survive aux redémarrages du pod** (crash, `kubectl rollout restart`, redémarrage Minikube...), `k8s/cortex-elasticsearch.yaml` utilise un **PersistentVolumeClaim** de 5 Gi (storageClass `standard`) :

```yaml
volumes:
- name: data
  persistentVolumeClaim:
    claimName: cortex-elasticsearch-data
```

Avec `securityContext.fsGroup: 1000` au niveau pod pour que l'utilisateur `elasticsearch` (uid 1000) puisse écrire sur le volume monté, et `strategy: Recreate` pour éviter que deux pods n'essaient de monter simultanément le PVC RWO lors d'un rolling update.

> 📝 **Historique** : ce volume était initialement en `emptyDir` (POC ultra-light, gain de 5 Gi de stockage Minikube). Mais cela imposait de **refaire toute la config UI Cortex à chaque restart** — usine à gaz pour la soutenance. Migré vers PVC le 2026-05-07. La perte de stockage est négligeable (5 Gi sur les 300 Go SSD).

**Conséquence pratique** : `./k8s/bootstrap-cortex.sh` reste idempotent et peut être relancé sans risque, mais après le premier vrai bootstrap suivi des étapes § 4.5.2 à § 4.5.6, **plus besoin de re-configurer** — relancer Minikube récupère tout intact (org SOC, users, analyzers, API Key, jobs history).

## 5. Est-ce viable en production ?
Absolument pas ! 🚨
Ce profil correspond à un "Proof-Of-Concept" (POC) exclusif au PFE. En production réelle :
- Cassandra nécessiterait 4-8Go de RAM dédiés
- Cortex aurait besoin de 2-4Go avec ses propres instances Elasticsearch
- TheHive tournerait en cluster HA (haute disponibilité) avec 3+ nœuds

## 6. Comment tester ?
*(Note : l'initialisation de Cassandra + TheHive 4 prend entre 3 et 5 minutes au premier démarrage).*

### Test TheHive 4
Dès que `kubectl get pods -n soc-tools | grep thehive4` affiche `Running 1/1` :
1. Port-forward pour accéder à l'UI :
   ```bash
   kubectl port-forward svc/thehive -n soc-tools 9000:9000
   ```
2. Navigateur : `http://localhost:9000`
3. Login : **`admin@thehive.local`** / **`secret`** (créé automatiquement par TheHive 4 au premier démarrage)
4. Bascule vers l'organisation **SOC** (en haut → sélecteur d'org)
5. Lance un scan Nmap : `sudo nmap -sS -A 10.244.0.0/16`
6. **Alertes** dans le menu de gauche → la nouvelle alerte Wazuh apparaît dans les ~30 secondes, puis le bot IA l'enrichit avec les sections `📋 TRIAGE SOC N1` et `🔍 INVESTIGATION SOC N2 (RCA)` dans la description (cf. Sprint 6)

### Test Cortex
```bash
# Port-forward Cortex
kubectl port-forward svc/cortex -n soc-tools 9001:9001
curl http://localhost:9001/api/status
# Sortie attendue : {"versions":{"Cortex":"3.1.7-1",...}}
```
Pour la configuration complète (bootstrap superadmin, création organisation SOC, utilisateurs, activation des analyzers, intégration avec TheHive 4 et test sur observable), suivre la procédure détaillée en **§ 4.4 (bootstrap)** et **§ 4.5 (configuration UI)**.

### Test du lien TheHive 4 ↔ Cortex
```bash
# Le statut Cortex côté TheHive doit être "OK"
kubectl exec deploy/thehive4 -n soc-tools -- curl -s http://localhost:9000/api/status \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['connectors']['cortex'])"
# {"enabled":True,"status":"OK","servers":[{"name":"cortex-local","status":"OK"}]}
```

## 7. Fichiers de Référence
- `k8s/thehive4-stack.yaml` : Manifest principal TheHive 4 — Cassandra + ConfigMap `application.conf` + Deployment TheHive 4.1.24 + Service. Contient aussi la config Cortex (à renseigner avec la clé API du user `thehive-integration`).
- `k8s/cortex-deployment.yaml` : Deployment + Service Cortex 3.1.7
- `k8s/cortex-elasticsearch.yaml` : Deployment + Service Elasticsearch 7.17.12 (partagé entre Cortex et TheHive 4)
- `k8s/bootstrap-cortex.sh` : Script idempotent de migration ES + création du superadmin Cortex
- `k8s/custom-w2thive.py` : Script d'intégration Wazuh → TheHive 4 (patché pour API v0 : `POST /api/alert`)
- `k8s/custom-w2thive` : Wrapper shell pour le script
- ~~`k8s/thehive-values.yaml`~~ : ⚠️ obsolète — config Helm TheHive 5, conservé pour référence historique uniquement (cf. backup `/tmp/th5-backup/`)

## 8. Procédure complète — résumé étape-par-étape

Pour rejouer le sprint à partir de zéro (par exemple sur une machine vierge) :

```bash
# 1. Cortex 3.1.7 + ES 7.17.12 dédié
kubectl apply -f k8s/cortex-elasticsearch.yaml
kubectl apply -f k8s/cortex-deployment.yaml
./k8s/bootstrap-cortex.sh                    # → admin/thehive1234

# 2. UI Cortex (port-forward 9001) :
#    - Créer org SOC (§ 4.5.2)
#    - Créer users socadmin (orgadmin) + thehive-integration (analyze) (§ 4.5.3)
#    - Activer analyzers (§ 4.5.4)
#    - Récupérer API key de thehive-integration (§ 4.5.5 étape 1)

# 3. Coller la clé Cortex dans k8s/thehive4-stack.yaml (placeholder PLACEHOLDER_CORTEX_KEY)

# 4. TheHive 4
kubectl apply -f k8s/thehive4-stack.yaml
# Attendre ~3 min (Cassandra + schéma TheHive)

# 5. Créer org SOC + bot user dans TheHive 4 (§ 3.1) → récupérer API key
#    Coller cette clé dans :
#      - k8s/ai-soc-bot-deployment.yaml (env THEHIVE_API_KEY)
#      - ossec.conf du pod wazuh-manager-master-0 (bloc <integration>)
kubectl apply -f k8s/ai-soc-bot-deployment.yaml
kubectl rollout restart deployment/ai-soc-bot -n soc-tools

# 6. Wazuh integration (§ 3.2 et § 3.3)
kubectl cp k8s/custom-w2thive.py wazuh/wazuh-manager-master-0:/var/ossec/integrations/custom-w2thive.py
kubectl cp k8s/custom-w2thive    wazuh/wazuh-manager-master-0:/var/ossec/integrations/custom-w2thive
# (ajuster permissions, éditer ossec.conf, redémarrer wazuh-control)

# 7. Test E2E
sudo nmap -sS -A 10.244.0.0/16
kubectl logs -l app=ai-soc-bot -n soc-tools -f
# → ✅ Alerte ~xxxx enrichie    (visible dans TheHive UI)
```
