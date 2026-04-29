# Sprint 4 : Déploiement de Suricata (IDS)

## 1. Introduction
Ce Sprint visait à transformer ce simple laboratoire logistique Kubernetes en un véritable outil de cyberdéfense réseau. Pour ce faire, nous devions déployer une sentinelle sur le cluster (Suricata) et la relier à la tour de contrôle (Wazuh).

## 2. Déploiement "HostBased"
En Cloud-Native, les conteneurs sont isolés du réseau principal pour des raisons de sécurité. 
Pour que Suricata puisse lire ton réseau :
1. Nous lui avons attribué le privilège `hostNetwork: true`. Ainsi, il voit la carte réseau de ton système Ubuntu hôte.
2. Nous l'avons déployé en tant que `DaemonSet`. Le DaemonSet s'assure qu'un Pod Suricata sera toujours présent de force sur chaque nœud du cluster, même si on ajoute 5 nouvelles machines demain. (Auto-scaling géré par K8s nativement).

## 3. Le Pont de Logs (`eve.json`)
Suricata écrit ses détections (par exemple, "quelqu'un essaie la faille EternalBlue" ou "Scan Nmap brutal détecté") dans le fichier `/var/log/suricata/eve.json`.
Cependant, Suricata est dans un Pod, et Wazuh dans un autre !
La solution Cloud-Native a été d'utiliser un volume partagé : un `hostPath`. 
1. Le DaemonSet Suricata écrit en direct sur le disque dur de l'hôte (ton `/var` physique ou `minikube`).
2. Le Manager Wazuh monte ce même dossier physique et l'aspire toutes les secondes via sa balise `localfile`.

## 4. Commandes exécutées dans ce Sprint

```bash
# Antigravity a généré et appliqué le fichier yaml complet du Daemonset.
# Une modification a été faite dans le kustomization.yml pour intégrer Suricata.

# Antigravity a également mis à jour le ConfigMap "wazuh-conf" pour inclure ce pipeline de log :
# <localfile>
#   <log_format>json</log_format>
#   <location>/var/log/suricata/eve.json</location>
# </localfile>

# Application
kubectl apply -k wazuh/
```

## 5. Comment tester tout ça ?

D'abord, vérifie que la sentinelle est en place :
```bash
kubectl get pods -l app=suricata -n wazuh
```

Ensuite, nous ferons notre test "End-to-End" :
1. Déclenche une attaque légère depuis ton propre PC vers n'importe quelle adresse du réseau interne. Un simple NMAP agressif :
   ```bash
   sudo nmap -sS -A 10.244.0.0/16
   ```
2. Rends-toi sur le Wazuh Dashboard.
3. Va sur "Menu (en haut à gauche) -> Modules -> Threat Hunting".
4. Regarde les événements. Tu y trouveras bientôt l'alerte fraîchement générée par notre IDS local !
