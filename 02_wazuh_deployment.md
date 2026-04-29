# Sprint 2 : Déploiement de Wazuh en mode "Low-Resource"

## 1. Introduction
Wazuh ne fournit pas officiellement de "Helm Chart" classique (comme on peut le trouver pour Nginx ou PostgreSQL). La méthode officielle et sécurisée recommandée par Wazuh est d'utiliser leur dépôt de Manifests Kubernetes dynamiques (`kustomization`). Nous allons donc suivre la voix de l'expertise DevSecOps : utiliser les sources officielles, mais en les patchant !

## 2. Le Défi de la RAM (Le problème OOMKilled)
Si l'on déploie Wazuh par défaut, l'Indexer (qui est un "mini moteur de recherche Google" interne pour tes logs) s'attend à être sur un gros serveur. Sur notre Minikube de 10 Go, il ferait planter la machine avec l'erreur `OOMKilled` (Out Of Memory).
Pour contourner cela, nous avons :
1. **Désactivé la haute-disponibilité** (1 seule base de données au lieu de 3, et 1 seul Manager au lieu de 3).
2. **Bridé la machine virtuelle Java (JVM)** de l'Indexer avec la variable `OPENSEARCH_JAVA_OPTS="-Xms2g -Xmx2g"`.
3. **Réduit les limites Kubernetes** pour l'Indexer (3 Go limit) et le Manager (1 Go limit).
4. **Modifié le stockage** pour utiliser le disque de Minikube en direct (`StorageClass: standard`).

## 3. Mise en Œuvre
Je (Antigravity) me suis chargé du gros œuvre en arrière-plan :

```bash
# 1. Récupération du dépôt officiel Wazuh v4.9.0
git clone https://github.com/wazuh/wazuh-kubernetes.git -b v4.9.0 --depth=1
cd wazuh-kubernetes

# 2. Génération des certificats SSL/TLS obligatoires
./wazuh/certs/indexer_cluster/generate_certs.sh
./wazuh/certs/dashboard_http/generate_certs.sh

# 3. Optimisation des fichiers YAML (fait via Antigravity)
# - Modification de wazuh/indexer_stack/wazuh-indexer/cluster/indexer-sts.yaml
# - Modification de wazuh/wazuh_managers/wazuh-master-sts.yaml
# - Modification de wazuh/kustomization.yml pour enlever les 'workers'

# 4. Lancement du déploiement
kubectl apply -k wazuh/
```

## 4. Tests de Validation
Il faut maintenant attendre environ 5 à 10 minutes que ton ordinateur télécharge les images Docker (qui font plusieurs Go) et lance Java.
Tape cette commande pour surveiller l'état en temps réel :
```bash
kubectl get pods -n wazuh -w
```
*(Appuie sur `Ctrl+C` pour quitter)*

Les 3 "Pods" doivent atteindre l'état `Running` et `1/1` ou `2/2`. 
S'ils restent sur `Init:1/2` ou `ContainerCreating`, c'est normal, c'est en train de télécharger.

Et pour voir si les services finaux sont prêts :
```bash
kubectl get services -n wazuh
```

## 5. Configuration du Multi-Tenant
Wazuh permet nativement le multi-tenant via les **Groupes d'agents**. 
Nous avons décidé ensemble (pour simuler ce PFE) de créer deux entités cloisonnées : la Banque et l'Hôpital. En tant que DevSecOps, j'ai simulé une requête API via le gestionnaire de groupe interne :
```bash
# Entrer dans le manager Wazuh et créer les groupes silencieusement
kubectl exec -it wazuh-manager-master-0 -n wazuh -- /var/ossec/bin/agent_groups -a -q -g tenant-hopital
kubectl exec -it wazuh-manager-master-0 -n wazuh -- /var/ossec/bin/agent_groups -a -q -g tenant-banque
```
Si tu regardes dans ton Dashboard Wazuh (Section "Wazuh > Management > Groups"), tu verras ces deux groupes prêts à accueillir leurs futurs ordinateurs respectifs sans partager aucune alerte de sécurité entre eux !
