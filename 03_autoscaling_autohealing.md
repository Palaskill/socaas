# Sprint 3 : Auto-Scaling & Auto-Healing

## 1. Introduction
Avoir un SIEM c'est bien, avoir un SIEM qui ne tombe jamais en panne c'est mieux ! Dans un environnement Cloud-Native, nous voulons que Kubernetes corrige de lui-même les erreurs système.
- **Auto-healing** : Capacité de K8s à redémarrer automatiquement Wazuh si son API ne répond plus (grâce aux *Probes*).
- **Auto-scaling** : Capacité de K8s à multiplier les copies de Wazuh Manager si les agents envoient trop de logs d'un coup (grâce au *HPA*).

## 2. Liveness & Readiness Probes (Sondes)
Nous avons configuré deux sondes sur le `wazuh-manager-master` :
1. **Liveness Probe (Port 1515)** : Vérifie régulièrement si le port d'enregistrement des agents est ouvert. Si le port se ferme (suite à un bug de Wazuh), Kubernetes "tue" violemment le pod et le recrée depuis zéro.
2. **Readiness Probe (Port 55000)** : Vérifie si l'API est chaude et prête à répondre. Tant qu'elle ne répond pas "OK", K8s refuse d'envoyer le trafic réseau dessus.

## 3. Horizontal Pod Autoscaler (HPA)
Pour que l'HPA fonctionne, il faut un "thermomètre" pour mesurer le cluster. Ce thermomètre s'appelle le `metrics-server` (que nous avons activé sur Minikube).

La règle d'autoscaling que nous avons injectée dicte ceci :
- **Min Replicas** : 1
- **Max Replicas** : 2 *(Limité volontairement pour ne pas remplir les 10Go de ton Ubuntu)*
- **Condition** : Si le CPU du pod dépasse 80%, lance le deuxième Replica.

## 4. Commandes exécutées dans ce Sprint (pour ton rapport)

```bash
# Activation des métriques Minikube (le thermomètre)
minikube addons enable metrics-server -p pfe-wazuh

# Création du fichier YAML du HPA (qui a été inséré dans le dossier des managers)
# wazuh-hpa.yaml a été créé avec maxReplicas = 2.

# Application des sondes et du HPA
kubectl apply -k wazuh/
```

## 5. Comment tester tout ça ?

### Tester l'Autoscaling (HPA)
Tape la commande magique pour voir ton autoscaler en direct :
```bash
kubectl get hpa -n wazuh -w
```
Tu verras la colonne `TARGETS` qui va afficher `<unknown>/80%` avant de se transformer en `% actuel/80%` (par exemple `3%/80%`). S'il passe ce palier, le nombre de REPLICAS passera de 1 à 2 !

### Tester l'Auto-healing (Crash provoqué)
Tu peux entrer dans le pod et "tuer" de force le cœur de Wazuh pour voir la réaction de Kubernetes :
```bash
# Entrer dans le manager
kubectl exec -it wazuh-manager-master-0 -n wazuh -- bash

# (Dans le pod) : Tuer le processus principal
pkill ossec-analysisd
```
Attends quelques secondes, et l'architecture K8s remarquera que l'agent ne répond plus sur ses ports vitaux et le pod sera automatiquement relancé.
