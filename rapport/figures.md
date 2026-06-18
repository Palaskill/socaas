# Figures — Chapitres 1 & 2

Ce fichier décrit chaque figure référencée dans `chapitre1_introduction.tex` et
`chapitre2_etat_de_l_art.tex`. Pour chacune : le **nom de fichier attendu**, la
**légende**, et la **méthode de génération recommandée** (diagramme Mermaid à
exporter, prompt de génération IA, et/ou URL d'une image de référence).

> **Où placer les images** : `rapport/figures/`. Le code LaTeX pointe vers
> `figures/<nom>.png`.
>
> **Rendu Mermaid** : copier le code dans <https://mermaid.live>, puis
> *Actions → Export PNG* (ou SVG, recommandé pour l'impression). Résolution
> conseillée : largeur ≥ 1600 px.
>
> **Packages LaTeX requis** (préambule du `main.tex`) :
> `babel[french]`, `graphicx`, `booktabs`, `tabularx`, `xcolor[table]`,
> `hyperref`, `caption`.

---

## Fig. 1.1 — Surface d'attaque Cloud-Native
- **Fichier** : `figures/fig1-1-cloud-native-surface.png`
- **Légende** : Surface d'attaque d'un environnement Cloud-Native (du périmètre classique au trafic est-ouest entre microservices).
- **Méthode recommandée : prompt IA** (illustration conceptuelle).

**Prompt IA :**
> Technical conceptual illustration, clean flat vector style, dark navy and teal
> palette. A Kubernetes cluster drawn as a large rounded container holding many
> small hexagonal microservice pods connected by glowing "east-west" traffic
> lines between them. A dashed perimeter firewall on the outside (labelled
> "North-South") with a few arrows crossing it. Small warning icons on some pods
> (vulnerable image, exposed secret, misconfiguration). Minimal labels in
> English, lots of negative space, no photorealism, infographic look, 16:9.

**Alternative Mermaid (version simplifiée) :**
```mermaid
flowchart LR
    Internet((Internet)) -- "Nord-Sud" --> FW[/"Pare-feu périmétrique"/]
    FW --> C
    subgraph C["Cluster Kubernetes"]
        direction LR
        A[Microservice A] <-- "Est-Ouest" --> B[Microservice B]
        B <-- "Est-Ouest" --> D[Microservice C]
        A <-- "Est-Ouest" --> D
    end
    A:::warn
    classDef warn stroke:#e74c3c,stroke-width:2px;
```

---

## Fig. 1.2 — Cycle Scrum
- **Fichier** : `figures/fig1-2-scrum.png`
- **Légende** : Cycle itératif Scrum appliqué au PFE.
- **Méthode recommandée : Mermaid.**

```mermaid
flowchart LR
    PB["Product Backlog<br/>(encadrant = PO)"] --> SP["Sprint Backlog"]
    SP --> S(("Sprint<br/>(1–2 semaines)"))
    S --> INC["Incrément<br/>livrable testé"]
    INC --> REV["Revue de sprint"]
    REV -- "feedback" --> PB
    S -. "suivi quotidien" .-> S
```

**Alternative : URL d'image libre** — diagramme Scrum générique sous licence
libre disponible sur Wikimedia Commons :
<https://commons.wikimedia.org/wiki/Category:Scrum_(software_development)>

---

## Fig. 2.1 — SIEM monolithique vs distribué
- **Fichier** : `figures/fig2-1-siem-mono-vs-distribue.png`
- **Légende** : Architecture SIEM monolithique centralisée versus distribuée.
- **Méthode recommandée : Mermaid.**

```mermaid
flowchart TB
    subgraph MONO["Monolithique (centralisé)"]
        direction TB
        L1[Logs] --> M1[("SIEM unique<br/>collecte + index + UI")]
        L2[Logs] --> M1
        M1 --> U1[Analyste]
    end
    subgraph DIST["Distribué (cloud-native)"]
        direction TB
        L3[Logs] --> CO[Collecteurs]
        CO --> IX[("Indexer répliqué")]
        IX --> API[API / Manager]
        API --> UI[Dashboard]
        UI --> U2[Analyste]
    end
```

---

## Fig. 2.2 — Architecture Kubernetes
- **Fichier** : `figures/fig2-2-kubernetes-archi.png`
- **Légende** : Plan de contrôle et nœuds de travail de Kubernetes.
- **Méthode recommandée : URL officielle** (diagramme canonique) **ou Mermaid**.

**URL de référence (documentation officielle Kubernetes) :**
<https://kubernetes.io/docs/concepts/overview/components/> — la page contient le
schéma officiel des composants (réutilisable, licence CC BY 4.0).

**Mermaid (version reproductible) :**
```mermaid
flowchart LR
    subgraph CP["Control Plane"]
        API[kube-apiserver]
        ETCD[(etcd)]
        SCH[kube-scheduler]
        CM[controller-manager]
        API --- ETCD
        API --- SCH
        API --- CM
    end
    subgraph N1["Worker Node 1"]
        K1[kubelet] --> P1[Pods]
        KP1[kube-proxy]
    end
    subgraph N2["Worker Node 2"]
        K2[kubelet] --> P2[Pods]
        KP2[kube-proxy]
    end
    API --> K1
    API --> K2
```

---

## Fig. 2.3 — Pipeline multi-thread de Suricata
- **Fichier** : `figures/fig2-3-suricata-pipeline.png`
- **Légende** : Capture → décodage → détection → sortie `eve.json`.
- **Méthode recommandée : Mermaid.**

```mermaid
flowchart LR
    NIC["Interface réseau<br/>(hostNetwork)"] --> ACQ["Acquisition<br/>de paquets"]
    ACQ --> DEC["Décodage<br/>+ flux/streams"]
    DEC --> DET["Moteur de détection<br/>(règles ET/Snort)"]
    DET --> OUT["Sortie EVE<br/>(eve.json)"]
    OUT --> WZ["Wazuh Manager<br/>(localfile)"]
    DET -. "multi-thread<br/>(N cœurs)" .- DET
```

---

## Fig. 2.4 — Flux SOAR (TheHive ↔ Cortex)
- **Fichier** : `figures/fig2-4-soar-thehive-cortex.png`
- **Légende** : De l'alerte au cas enrichi.
- **Méthode recommandée : Mermaid.**

```mermaid
flowchart LR
    AL["Alerte<br/>(Wazuh/Suricata)"] --> TH["TheHive<br/>Case management"]
    TH --> OBS["Observables<br/>(IP, hash, URL)"]
    OBS --> CX["Cortex<br/>Analyzers"]
    CX -- "enrichissement<br/>(GeoIP, réputation…)" --> TH
    TH --> AN["Analyste SOC<br/>(décision)"]
```

---

## Fig. 2.5 — Pipeline d'analyse IA SOC (N1/N2)
- **Fichier** : `figures/fig2-5-pipeline-ia-soc.png`
- **Légende** : Triage N1 (LLM local) puis investigation N2 (RCA déterministe).
- **Méthode recommandée : Mermaid** (fidèle au code `ai-soc-bot.py`).

```mermaid
flowchart TB
    A["Alerte TheHive"] --> DUP{"Duplicat /<br/>flood ?"}
    DUP -- oui --> SKIP["Collapse / triage<br/>heuristique"]
    DUP -- non --> KB["Knowledge base<br/>Suricata"]
    KB --> N1["Triage N1<br/>(LLM qwen2:1.5b, JSON)"]
    N1 --> FLOOR["Floor de sévérité<br/>déterministe"]
    FLOOR --> VP{"VRAI_POSITIF ?"}
    VP -- non --> PATCH["PATCH TheHive<br/>(N1 seul)"]
    VP -- oui --> N2["Investigation N2<br/>(playbook déterministe)"]
    N2 --> PATCH
    SKIP --> PATCH
```

**Note de cohérence** : le N2 n'est **pas** un second appel LLM — il est
construit par un moteur de playbooks (`build_n2_templated`). Ne pas dessiner de
flèche vers Ollama pour le N2.

---

---

# Chapitre 3 — Architecture & Conception

## Fig. 3.1 — Architecture de déploiement Kubernetes
- **Fichier** : `figures/fig3-1-architecture-globale.{svg,pdf}`
- **Légende** : Namespaces, composants et flux principaux.
- **Méthode : Mermaid** (`fig3-1-architecture-globale.mmd`).

```mermaid
flowchart TB
    ATT["Attaquant<br/>(nmap / flood)"] -. "trafic" .-> SUR
    subgraph CL["Cluster Kubernetes — Minikube (12 Go / 4 vCPU)"]
      subgraph NSW["Namespace : wazuh"]
        SUR["Suricata<br/>(DaemonSet)"] --> WM["Wazuh Manager<br/>(StatefulSet)"]
        WM --> WI[("Wazuh Indexer<br/>OpenSearch")]
        WI --> WD["Wazuh Dashboard"]
      end
      subgraph NSS["Namespace : soc-tools"]
        TH["TheHive 4"] --> CAS[("Cassandra")]
        TH --> ES[("cortex-elasticsearch")]
        CX["Cortex"] --> ES
        BOT["AI SOC Bot"] --> OLL["Ollama<br/>(qwen2:1.5b)"]
        BOT --> TH
      end
      WM -- "POST /api/alert" --> TH
    end
    WD --> ANA["Analyste SOC"]
    TH --> ANA
```

## Fig. 3.2 — Flux réseau autorisés (Zero-Trust)
- **Fichier** : `figures/fig3-2-securite-flux.{svg,pdf}`
- **Méthode : Mermaid** (`fig3-2-securite-flux.mmd`). Voir le `.mmd` pour le code.

## Fig. 3.3 — Multi-tenant : shared vs dedicated
- **Fichier** : `figures/fig3-3-multitenant.{svg,pdf}`
- **Méthode : Mermaid** (`fig3-3-multitenant.mmd`).

## Fig. 3.4 — Pipeline de données (diagramme de séquence)
- **Fichier** : `figures/fig3-4-pipeline-sequence.{svg,pdf}`
- **Méthode : Mermaid `sequenceDiagram`** (`fig3-4-pipeline-sequence.mmd`).

```mermaid
sequenceDiagram
    actor Att as Attaquant
    participant Sur as Suricata
    participant Wz as Wazuh Manager
    participant Th as TheHive 4
    participant Bot as AI SOC Bot
    participant Ol as Ollama
    actor Ana as Analyste SOC
    Att->>Sur: scan / flood réseau
    Sur->>Sur: écrit eve.json
    Wz->>Sur: lit eve.json (localfile)
    Wz->>Th: POST /api/alert
    loop poll 15 s
        Bot->>Th: POST /api/alert/_search
    end
    Bot->>Ol: Triage N1 (JSON strict)
    Ol-->>Bot: verdict, urgence, MITRE
    Bot->>Bot: N2 déterministe (playbook)
    Bot->>Th: PATCH /api/alert (enrichi)
    Ana->>Th: consulte l'alerte enrichie
```

---

# Chapitre 4 — Réalisation

## Fig. 4.1 — Répartition du budget RAM
- **Fichier** : `figures/fig4-1-repartition-ram.{svg,pdf}`
- **Méthode : Mermaid `pie`** (`fig4-1-repartition-ram.mmd`).

## Fig. 4.2 — Pont de logs Suricata → Wazuh (hostPath)
- **Fichier** : `figures/fig4-2-suricata-bridge.{svg,pdf}`
- **Méthode : Mermaid** (`fig4-2-suricata-bridge.mmd`).

## Fig. 4.3 — Diagramme d'activité du bot IA (anti-flood)
- **Fichier** : `figures/fig4-3-bot-activite.{svg,pdf}`
- **Méthode : Mermaid** (`fig4-3-bot-activite.mmd`).

---

# Chapitre 5 — Tests & Validation

## Fig. 5.1 — Stratégie de tests
- **Fichier** : `figures/fig5-1-strategie-tests.{svg,pdf}`
- **Méthode : Mermaid** (`fig5-1-strategie-tests.mmd`).

## Captures d'écran (§ 5.4) — À RÉALISER par l'étudiant
Ce sont de **vraies captures** à produire sur le cluster ; elles ne peuvent pas
être générées. Le rapport affiche un cadre de remplacement tant que le fichier
est absent. Fichiers attendus dans `figures/` :

| Fichier | Comment l'obtenir |
|---|---|
| `capture-wazuh-dashboard.png` | Dashboard Wazuh → Threat Hunting, filtre `rule.groups: suricata`, après un scan nmap. |
| `capture-thehive-alerte.png` | TheHive (org SOC) → ouvrir une alerte enrichie montrant les sections *Triage N1* et *Investigation N2*. |
| `capture-bot-logs.png` | `kubectl logs -l app=ai-soc-bot -n soc-tools -f` pendant un scan (pipeline N1 + anti-flood). |

---

# Chapitre 6 — Discussion & Perspectives

## Fig. 6.1 — Architecture cible de production
- **Fichier** : `figures/fig6-1-cible-production.{svg,pdf}`
- **Méthode : Mermaid** (`fig6-1-cible-production.mmd`). GitOps (ArgoCD), Vault,
  mTLS, nœuds GPU, multi-cluster.

---

## Récapitulatif

| Figure | Fichier (base) | Méthode | Type Mermaid |
|---|---|---|---|
| 1.1 | `fig1-1-cloud-native-surface` | Prompt IA (ou Mermaid) | flowchart |
| 1.2 | `fig1-2-scrum` | Mermaid (ou Wikimedia) | flowchart |
| 2.1 | `fig2-1-siem-mono-vs-distribue` | Mermaid | flowchart |
| 2.2 | `fig2-2-kubernetes-archi` | URL officielle K8s (ou Mermaid) | flowchart |
| 2.3 | `fig2-3-suricata-pipeline` | Mermaid | flowchart |
| 2.4 | `fig2-4-soar-thehive-cortex` | Mermaid | flowchart |
| 2.5 | `fig2-5-pipeline-ia-soc` | Mermaid | flowchart |
| 3.1 | `fig3-1-architecture-globale` | Mermaid | flowchart |
| 3.2 | `fig3-2-securite-flux` | Mermaid | flowchart |
| 3.3 | `fig3-3-multitenant` | Mermaid | flowchart |
| 3.4 | `fig3-4-pipeline-sequence` | Mermaid | sequenceDiagram |
| 4.1 | `fig4-1-repartition-ram` | Mermaid | pie |
| 4.2 | `fig4-2-suricata-bridge` | Mermaid | flowchart |
| 4.3 | `fig4-3-bot-activite` | Mermaid | flowchart |
| 5.1 | `fig5-1-strategie-tests` | Mermaid | flowchart |
| 6.1 | `fig6-1-cible-production` | Mermaid | flowchart |
| 5.4 (×3) | `capture-wazuh-dashboard`, `capture-thehive-alerte`, `capture-bot-logs` | Captures d'écran (à réaliser) | — |

> Tous les diagrammes Mermaid sont disponibles en source `.mmd` dans
> `rapport/figures/`, et exportés en `.svg` (vectoriel) **et** `.pdf` (inclusion
> LaTeX). Le rendu applique la charte du rapport (palette navy `#1F3B57`,
> police sans-serif lisible) via le fichier de configuration
> `.tools/mermaid/mermaid-config.json`. Régénération d'une figure :
>
> ```
> MMDC=.tools/mermaid/node_modules/.bin/mmdc
> $MMDC -i figures/<nom>.mmd -o figures/<nom>.svg \
>       -c .tools/mermaid/mermaid-config.json \
>       -p .tools/mermaid/puppeteer.json -b white
> $MMDC -i figures/<nom>.mmd -o figures/<nom>.pdf \
>       -c .tools/mermaid/mermaid-config.json \
>       -p .tools/mermaid/puppeteer.json -f
> ```

---

## Logos des outils (chapitre 2)

Logos officiels des outils, placés dans `rapport/figures/logos/` et inclus dans
le chapitre 2 (une planche de logos par section). `main.tex` ajoute ce dossier à
`\graphicspath`, donc on les référence par simple nom de fichier.

| Section | Fichiers | Figure |
|---|---|---|
| 2.1 SIEM | `splunk.png`, `elastic.png`, `wazuh.png` | Solutions SIEM évaluées |
| 2.2 Kubernetes | `docker.png`, `kubernetes.png` | Conteneurisation → orchestration |
| 2.3 IDS/IPS | `suricata.png`, `snort.png` | Moteurs IDS de référence |
| 2.4 SOAR | `thehive.png`, `cortex.png` | Couple TheHive \& Cortex |
| 2.5 IA SOC | `ollama.png` | Exécution de LLM en local |

> Sources : logos officiels (sites éditeurs / dépôts GitHub officiels /
> SimpleIcons). Les SVG monochromes ont été pixellisés en PNG transparent haute
> résolution (`.tools/mermaid/svg2png.js`) car `pdflatex` n'inclut pas le SVG.
> Marques déposées de leurs détenteurs respectifs, reproduites à titre
> d'illustration pédagogique.

## Placement des flottants

Toutes les figures et tableaux utilisent désormais le spécificateur `[H]`
(package `float`) afin d'apparaître **exactement** à leur position dans le texte,
dans l'ordre de lecture (plus de flottement en fin de page/section).
