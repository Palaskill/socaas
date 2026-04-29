# Sprint 6 : Dashboarding et Reporting unifié

## 1. Introduction
Pour ton PFE, le rapport final et la soutenance nécessitent des preuves visuelles de ce que tu as construit. Une architecture DevSecOps K8s est invisible. Ce qui compte au "Front-End", c'est le Dashboard.
Nous allons utiliser OpenSearch Dashboards (intégré dans Wazuh) pour créer des vues personnalisées.

## 2. Création d'un Dashboard étape par étape

### A. Filtrer l'IDS Suricata
1. Connecte-toi à l'interface Wazuh (`https://192.168.49.2:31612`).
2. Clique sur le menu latéral gauche `OpenSearch Dashboards` (ou `Discover`).
3. Dans la barre de recherche (le champ KQL), tape exactement ceci :
   `rule.groups : "suricata"`
4. Appuie sur "Save" en haut à droite. Nomme cette vue : `Recherche - Alertes réseau Suricata`.

### B. Créer le panneau visuel (Visualizations)
Au lieu de lire des lignes de texte basiques, nous allons créer les deux graphiques rois de la cybersécurité : le Top 10 des Attaques (Camembert) et l'Évolution temporelle (Histogramme).

#### B.1. Créer le Histogramme (Temps)
1. Rends-toi dans le menu général **OpenSearch Dashboards** (l'icône des 3 barres horizontales) et cherche **Visualize**.
2. Clique sur le bouton en haut à droite **Create visualization**.
3. Choisis **Vertical Bar** (Graphique à barres).
4. Comme "Index Pattern" (Source des données), sélectionne `wazuh-alerts-*`.
5. Configuration de l'Axe Y (La hauteur des barres) :
   - `Aggregation` : Choisis **Count** (Compte le nombre d'alertes).
6. Configuration de l'Axe X (Le temps en bas) :
   - Ajoute un Bucket > **X-axis**.
   - `Aggregation` : Choisis **Date Histogram**.
   - `Field` : `@timestamp`.
7. Ajoute de la couleur par type d'attaque !
   - Clique sur **Add sub-bucket** > **Split series**.
   - `Aggregation` : Choisis **Terms**.
   - `Field` : Choisis `rule.description.keyword` (Le nom de l'attaque).
8. Clique sur la flèche de gauche "Update" ou le bouton géant "Play". Tu verras un graphique de tes attaques IP/Nmap dans le temps !
9. Clique sur **Save**, nomme-le `[PFE] Chronologie des Attaques NIDS`.

#### B.2. Créer le Top 10 des IP (Camembert)
1. Toujours dans **Visualize**, clique sur **Create visualization** puis choisis **Pie** (Camembert).
2. Toujours avec `wazuh-alerts-*`.
3. Sous "Buckets", clique sur **Split slices**.
4. `Aggregation` : **Terms**
5. `Field` : **data.srcip.keyword** (Ou l'IP source de l'attaque).
6. `Size` : 10 (Pour faire un "Top 10").
7. Sauvegarde sous `[PFE] Top 10 IP Malicieuses`.

#### B.3. L'Assemblage du Tableau de Bord (Dashboard)
Maintenant on regroupe nos graphiques construits dans un écran de contrôle unifié :
1. Va dans la section **Dashboards** (toujours depuis le menu de gauche OpenSearch).
2. Clique sur **Create Dashboard**.
3. Clique en haut sur **Add**. La liste des graphiques que l'on vient de sauvegarder apparaît !
4. Clique sur `[PFE] Chronologie...` et sur `[PFE] Top 10...`. Redimensionne-les avec la souris pour que ça remplisse tout l'écran, ambiance salle de contrôle "Matrix".
5. Sauvegarde le Dashboard complet sous le nom `[SOC PFE] Main Dashboard`. Tu pourras montrer cet écran exact lors de ta soutenance !

## 3. Importer l'État de TheHive (Architecture de Production Idéale)
Dans notre laboratoire restreint, TheHive et Wazuh sont "découplés" visuellement. Chacun a son propre tableau de bord. 
Cependant, pour ton mémoire, voici **l'explication théorique complète** de ce qu'il faudrait faire si ton infrastructure avait 64 Go de RAM et pouvait faire de la "consolidation intégrale" :

1. **L'Approche "Script API to Elasticsearch" (Recommandée)** :
   On déploierait un petit pod contenant un script Python (`cronjob` K8s). Toutes les 5 minutes, ce script demande à TheHive le nombre de *Cases* ouverts, fermés et en cours via l'API. Il forge ensuite un document JSON avec ces statistiques et le pousse directement dans l'index d'OpenSearch/Wazuh. Ainsi, le Dashboard Wazuh afficherait les métriques TheHive en temps réel.

2. **L'Approche Logstash (Collecte de logs purs)** :
   L'entreprise configurerait TheHive pour écrire tous ses "Audits" (qui a ouvert quel dossier, à quelle heure) dans un fichier de logs `/var/log/thehive/application.log`. Un agent "Filebeat" lirait ce fichier en permanence et l'enverrait vers Logstash puis vers l'Indexer Wazuh, créant un "Super-SIEM" qui monitorise à la fois les intrus *et* les performances des analystes internes.

*En attendant ce budget serveur, tu utiliseras directement le panneau `Dashboards` natif de l'interface TheHive (`http://localhost:9000`) pour illustrer tes indicateurs SOC (Gestion d'incident) dans ton PFE.*

## 4. Génération de Rapports PDF (Preuves pour la Soutenance)
Le "Reporting" est vital dans un contexte d'entreprise pour prouver au management l'utilité du SOC.
Voici comment générer le rapport qui ira dans l'annexe de ton mémoire :
1. Reste dans l'interface Wazuh, ouvre le menu latéral gauche et clique sur le premier bouton **Wazuh**.
2. Va dans **Modules > Threat Hunting > Events**.
3. Dans la petite barre de recherche en haut, tape `rule.groups: suricata` pour n'afficher que tes attaques Nmap.
4. Selon ta version exacte de Wazuh (4.8/4.9), le bouton de génération de rapport se cache un peu :
   - Cherche le mot bleu **"Report"** ou **"Generate Report"** dans la petite barre d'outils juste au-dessus du premier graphique de vulnérabilité.
   - *OU BIEN* cherche le bouton tout en haut à droite nommé **"Share"** puis clique sur **"Generate PDF"** (Reporting OpenSearch).
   - *OU BIEN* cherche simplement une icône en forme de flèche vers le bas (Téléchargement/Export) à côté de la barre de recherche.
5. Une fois déclenché, patiente quelques minutes. Wazuh va assembler toutes tes données et télécharger un PDF professionnel à intégrer à la fin de ton livrable !
