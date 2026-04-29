#!/usr/bin/env bash
# =============================================================================
# deploy-tenant.sh — Déploiement Dédié d'une Stack SIEM Complète par Tenant
# =============================================================================
#
# Ce script automatise le déploiement d'une instance COMPLÈTE et ISOLÉE de la
# plateforme SIEM (Wazuh + Suricata + TheHive + Cortex + Ollama + AI Bot)
# pour un client dédié dans son propre namespace Kubernetes.
#
# Usage :
#   ./deploy-tenant.sh --tenant-name banque-xyz \
#                      --wazuh-ram 2g \
#                      --indexer-ram 3g \
#                      --thehive-ram 1g \
#                      --ollama-model tinyllama
#
# Pour supprimer un tenant :
#   ./deploy-tenant.sh --tenant-name banque-xyz --delete
#
# Auteur : PFE SIEM Cloud-Native
# Date   : Avril 2026
# =============================================================================

set -euo pipefail

# ═══════════════════════════════════════════════════
# COULEURS POUR L'AFFICHAGE
# ═══════════════════════════════════════════════════
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# ═══════════════════════════════════════════════════
# VALEURS PAR DÉFAUT
# ═══════════════════════════════════════════════════
TENANT_NAME=""
WAZUH_RAM="1024Mi"
WAZUH_CPU="500m"
INDEXER_RAM="2Gi"
INDEXER_JVM="1g"
INDEXER_CPU="500m"
THEHIVE_RAM="1024Mi"
THEHIVE_JVM="512m"
CASSANDRA_RAM="1536Mi"
CASSANDRA_JVM="1024m"
ES_RAM="1024Mi"
ES_JVM="512m"
CORTEX_RAM="512Mi"
OLLAMA_RAM="900Mi"
OLLAMA_MODEL="tinyllama"
BOT_ENABLED="true"
DELETE_MODE="false"
DRY_RUN="false"
WAZUH_VERSION="4.9.0"
STORAGE_CLASS="standard"

# ═══════════════════════════════════════════════════
# FONCTIONS UTILITAIRES
# ═══════════════════════════════════════════════════

banner() {
    echo -e "${CYAN}"
    echo "╔══════════════════════════════════════════════════════════════╗"
    echo "║         🛡️  PFE SIEM — Déploiement Tenant Dédié            ║"
    echo "║                                                            ║"
    echo "║  Stack : Wazuh + Suricata + TheHive + Cortex + IA SOC      ║"
    echo "╚══════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

log_info()  { echo -e "${BLUE}[INFO]${NC}  $1"; }
log_ok()    { echo -e "${GREEN}[OK]${NC}    $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

usage() {
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Options obligatoires :"
    echo "  --tenant-name NAME      Nom du tenant (ex: banque-xyz, hopital-abc)"
    echo ""
    echo "Options de ressources (avec valeurs par défaut) :"
    echo "  --wazuh-ram SIZE        RAM Wazuh Manager (défaut: 1024Mi)"
    echo "  --indexer-ram SIZE      RAM Wazuh Indexer (défaut: 2Gi)"
    echo "  --thehive-ram SIZE      RAM TheHive (défaut: 1024Mi)"
    echo "  --ollama-model MODEL    Modèle IA (défaut: tinyllama)"
    echo "  --no-bot                Désactiver le bot IA SOC"
    echo "  --storage-class CLASS   StorageClass K8s (défaut: standard)"
    echo ""
    echo "Actions :"
    echo "  --delete                Supprimer le tenant et toutes ses ressources"
    echo "  --dry-run               Générer les manifests sans les appliquer"
    echo ""
    echo "Exemples :"
    echo "  $0 --tenant-name banque-xyz"
    echo "  $0 --tenant-name hopital --wazuh-ram 2Gi --indexer-ram 4Gi"
    echo "  $0 --tenant-name banque-xyz --delete"
    exit 1
}

# ═══════════════════════════════════════════════════
# PARSING DES ARGUMENTS
# ═══════════════════════════════════════════════════
parse_args() {
    while [[ $# -gt 0 ]]; do
        case $1 in
            --tenant-name)    TENANT_NAME="$2"; shift 2 ;;
            --wazuh-ram)      WAZUH_RAM="$2"; shift 2 ;;
            --indexer-ram)    INDEXER_RAM="$2"; shift 2 ;;
            --thehive-ram)    THEHIVE_RAM="$2"; shift 2 ;;
            --ollama-model)   OLLAMA_MODEL="$2"; shift 2 ;;
            --no-bot)         BOT_ENABLED="false"; shift ;;
            --storage-class)  STORAGE_CLASS="$2"; shift 2 ;;
            --delete)         DELETE_MODE="true"; shift ;;
            --dry-run)        DRY_RUN="true"; shift ;;
            --help|-h)        usage ;;
            *) log_error "Option inconnue: $1"; usage ;;
        esac
    done

    if [[ -z "$TENANT_NAME" ]]; then
        log_error "Le paramètre --tenant-name est obligatoire."
        usage
    fi

    # Normaliser le nom (minuscules, pas d'espaces, pas de caractères spéciaux)
    TENANT_NAME=$(echo "$TENANT_NAME" | tr '[:upper:]' '[:lower:]' | tr ' ' '-' | tr -cd 'a-z0-9-')
    NAMESPACE="tenant-${TENANT_NAME}"
}

# ═══════════════════════════════════════════════════
# VÉRIFICATIONS PRÉALABLES
# ═══════════════════════════════════════════════════
check_prerequisites() {
    log_info "Vérification des prérequis..."

    if ! command -v kubectl &> /dev/null; then
        log_error "kubectl n'est pas installé. Installe-le d'abord."
        exit 1
    fi

    if ! kubectl cluster-info &> /dev/null; then
        log_error "Cluster Kubernetes non accessible. Démarre Minikube d'abord :"
        echo "  minikube start -p pfe-wazuh --memory=10240 --cpus=4"
        exit 1
    fi

    log_ok "kubectl et cluster K8s accessibles."
}

# ═══════════════════════════════════════════════════
# SUPPRESSION D'UN TENANT
# ═══════════════════════════════════════════════════
delete_tenant() {
    log_warn "⚠️  SUPPRESSION du tenant '${TENANT_NAME}' (namespace: ${NAMESPACE})"
    echo -e "${RED}Cette action est IRRÉVERSIBLE. Toutes les données seront perdues.${NC}"
    read -p "Taper 'SUPPRIMER' pour confirmer : " confirmation

    if [[ "$confirmation" != "SUPPRIMER" ]]; then
        log_info "Suppression annulée."
        exit 0
    fi

    log_info "Suppression du namespace ${NAMESPACE}..."
    kubectl delete namespace "${NAMESPACE}" --timeout=120s 2>/dev/null || true
    log_ok "Tenant '${TENANT_NAME}' supprimé avec succès."
}

# ═══════════════════════════════════════════════════
# GÉNÉRATION DU RÉPERTOIRE DE TRAVAIL
# ═══════════════════════════════════════════════════
setup_output_dir() {
    OUTPUT_DIR="/tmp/pfe-tenant-${TENANT_NAME}"
    rm -rf "${OUTPUT_DIR}"
    mkdir -p "${OUTPUT_DIR}"
    log_info "Répertoire de travail : ${OUTPUT_DIR}"
}

# ═══════════════════════════════════════════════════
# 1. NAMESPACE + RBAC + NETWORKPOLICIES
# ═══════════════════════════════════════════════════
generate_namespace_and_security() {
    log_info "Génération : Namespace + RBAC + NetworkPolicies..."

    cat > "${OUTPUT_DIR}/01-namespace-rbac-netpol.yaml" <<YAML
# ═══ Namespace isolé pour le tenant ${TENANT_NAME} ═══
apiVersion: v1
kind: Namespace
metadata:
  name: ${NAMESPACE}
  labels:
    tenant: ${TENANT_NAME}
    kubernetes.io/metadata.name: ${NAMESPACE}
---
# ═══ ServiceAccount dédié ═══
apiVersion: v1
kind: ServiceAccount
metadata:
  name: ${TENANT_NAME}-sa
  namespace: ${NAMESPACE}
---
# ═══ Role : Moindre privilège ═══
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: ${TENANT_NAME}-role
  namespace: ${NAMESPACE}
rules:
  - apiGroups: [""]
    resources: ["pods", "services", "configmaps", "secrets"]
    verbs: ["get", "list", "watch"]
  - apiGroups: [""]
    resources: ["pods/log"]
    verbs: ["get", "list"]
---
# ═══ RoleBinding ═══
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: ${TENANT_NAME}-binding
  namespace: ${NAMESPACE}
subjects:
  - kind: ServiceAccount
    name: ${TENANT_NAME}-sa
    namespace: ${NAMESPACE}
roleRef:
  kind: Role
  name: ${TENANT_NAME}-role
  apiGroup: rbac.authorization.k8s.io
---
# ═══ NetworkPolicy : Deny All par défaut (Zero Trust) ═══
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: ${NAMESPACE}
spec:
  podSelector: {}
  policyTypes:
    - Ingress
---
# ═══ NetworkPolicy : Autoriser le trafic interne au namespace ═══
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-internal
  namespace: ${NAMESPACE}
spec:
  podSelector: {}
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector: {}
YAML
    log_ok "Namespace + RBAC + NetworkPolicies générés."
}

# ═══════════════════════════════════════════════════
# 2. WAZUH INDEXER
# ═══════════════════════════════════════════════════
generate_wazuh_indexer() {
    log_info "Génération : Wazuh Indexer (${INDEXER_RAM} RAM, JVM=${INDEXER_JVM})..."

    cat > "${OUTPUT_DIR}/02-wazuh-indexer.yaml" <<YAML
# ═══ Wazuh Indexer (OpenSearch) — Tenant ${TENANT_NAME} ═══
apiVersion: v1
kind: Service
metadata:
  name: indexer
  namespace: ${NAMESPACE}
spec:
  selector:
    app: wazuh-indexer
  ports:
    - name: indexer-rest
      port: 9200
      targetPort: 9200
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: wazuh-indexer
  namespace: ${NAMESPACE}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: wazuh-indexer
  serviceName: indexer
  template:
    metadata:
      labels:
        app: wazuh-indexer
    spec:
      initContainers:
      - name: increase-vm-max-map
        image: busybox
        command: ["sysctl", "-w", "vm.max_map_count=262144"]
        securityContext:
          privileged: true
      containers:
      - name: wazuh-indexer
        image: wazuh/wazuh-indexer:${WAZUH_VERSION}
        resources:
          requests:
            memory: "${INDEXER_RAM}"
            cpu: "${INDEXER_CPU}"
          limits:
            memory: "${INDEXER_RAM}"
            cpu: "1000m"
        env:
        - name: OPENSEARCH_JAVA_OPTS
          value: "-Xms${INDEXER_JVM} -Xmx${INDEXER_JVM}"
        - name: bootstrap.memory_lock
          value: "true"
        - name: discovery.type
          value: "single-node"
        - name: plugins.security.disabled
          value: "true"
        - name: compatibility.override_main_response_version
          value: "true"
        ports:
          - containerPort: 9200
        volumeMounts:
          - name: indexer-data
            mountPath: /var/lib/wazuh-indexer
  volumeClaimTemplates:
    - metadata:
        name: indexer-data
      spec:
        accessModes: ["ReadWriteOnce"]
        storageClassName: ${STORAGE_CLASS}
        resources:
          requests:
            storage: 2Gi
YAML
    log_ok "Wazuh Indexer généré."
}

# ═══════════════════════════════════════════════════
# 3. WAZUH MANAGER
# ═══════════════════════════════════════════════════
generate_wazuh_manager() {
    log_info "Génération : Wazuh Manager (${WAZUH_RAM} RAM)..."

    cat > "${OUTPUT_DIR}/03-wazuh-manager.yaml" <<YAML
# ═══ Wazuh Manager — Tenant ${TENANT_NAME} ═══
apiVersion: v1
kind: Service
metadata:
  name: wazuh-manager
  namespace: ${NAMESPACE}
spec:
  selector:
    app: wazuh-manager
  ports:
    - name: registration
      port: 1515
      targetPort: 1515
    - name: api
      port: 55000
      targetPort: 55000
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: wazuh-manager
  namespace: ${NAMESPACE}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: wazuh-manager
  serviceName: wazuh-manager
  template:
    metadata:
      labels:
        app: wazuh-manager
    spec:
      containers:
      - name: wazuh-manager
        image: wazuh/wazuh-manager:${WAZUH_VERSION}
        resources:
          requests:
            memory: "${WAZUH_RAM}"
            cpu: "${WAZUH_CPU}"
          limits:
            memory: "${WAZUH_RAM}"
            cpu: "1000m"
        ports:
          - containerPort: 1515
            name: registration
          - containerPort: 55000
            name: api
        livenessProbe:
          tcpSocket:
            port: 1515
          initialDelaySeconds: 60
          periodSeconds: 15
          failureThreshold: 5
        readinessProbe:
          tcpSocket:
            port: 55000
          initialDelaySeconds: 90
          periodSeconds: 10
          failureThreshold: 5
        env:
          - name: INDEXER_URL
            value: "http://indexer:9200"
          - name: FILEBEAT_SSL_VERIFICATION_MODE
            value: "none"
        volumeMounts:
          - name: wazuh-data
            mountPath: /var/ossec/data
          - name: suricata-logs
            mountPath: /var/log/suricata
            readOnly: true
      volumes:
        - name: suricata-logs
          hostPath:
            path: /var/log/suricata
            type: DirectoryOrCreate
  volumeClaimTemplates:
    - metadata:
        name: wazuh-data
      spec:
        accessModes: ["ReadWriteOnce"]
        storageClassName: ${STORAGE_CLASS}
        resources:
          requests:
            storage: 500Mi
YAML
    log_ok "Wazuh Manager généré."
}

# ═══════════════════════════════════════════════════
# 4. WAZUH DASHBOARD
# ═══════════════════════════════════════════════════
generate_wazuh_dashboard() {
    log_info "Génération : Wazuh Dashboard..."

    cat > "${OUTPUT_DIR}/04-wazuh-dashboard.yaml" <<YAML
# ═══ Wazuh Dashboard — Tenant ${TENANT_NAME} ═══
apiVersion: v1
kind: Service
metadata:
  name: wazuh-dashboard
  namespace: ${NAMESPACE}
spec:
  type: NodePort
  selector:
    app: wazuh-dashboard
  ports:
    - name: dashboard
      port: 5601
      targetPort: 5601
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: wazuh-dashboard
  namespace: ${NAMESPACE}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: wazuh-dashboard
  template:
    metadata:
      labels:
        app: wazuh-dashboard
    spec:
      containers:
      - name: wazuh-dashboard
        image: wazuh/wazuh-dashboard:${WAZUH_VERSION}
        resources:
          requests:
            memory: "512Mi"
            cpu: "200m"
          limits:
            memory: "768Mi"
            cpu: "500m"
        ports:
          - containerPort: 5601
        env:
          - name: INDEXER_URL
            value: "http://indexer:9200"
          - name: WAZUH_API_URL
            value: "http://wazuh-manager:55000"
          - name: DASHBOARD_USERNAME
            value: "kibanaserver"
          - name: DASHBOARD_PASSWORD
            value: "kibanaserver"
          - name: SERVER_SSL_ENABLED
            value: "false"
YAML
    log_ok "Wazuh Dashboard généré."
}

# ═══════════════════════════════════════════════════
# 5. SURICATA IDS
# ═══════════════════════════════════════════════════
generate_suricata() {
    log_info "Génération : Suricata IDS (DaemonSet)..."

    cat > "${OUTPUT_DIR}/05-suricata.yaml" <<YAML
# ═══ Suricata IDS — Tenant ${TENANT_NAME} ═══
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: suricata
  namespace: ${NAMESPACE}
spec:
  selector:
    matchLabels:
      app: suricata
  template:
    metadata:
      labels:
        app: suricata
    spec:
      hostNetwork: true
      containers:
      - name: suricata
        image: jasonish/suricata:latest
        securityContext:
          privileged: true
        command: ["/bin/sh", "-c", "suricata-update && suricata -i eth0 -c /etc/suricata/suricata.yaml"]
        resources:
          requests:
            memory: "128Mi"
            cpu: "100m"
          limits:
            memory: "256Mi"
            cpu: "500m"
        volumeMounts:
        - name: log-dir
          mountPath: /var/log/suricata
      volumes:
      - name: log-dir
        hostPath:
          path: /var/log/suricata
          type: DirectoryOrCreate
YAML
    log_ok "Suricata IDS généré."
}

# ═══════════════════════════════════════════════════
# 6. THEHIVE + ELASTICSEARCH + CASSANDRA
# ═══════════════════════════════════════════════════
generate_thehive_stack() {
    log_info "Génération : TheHive + Elasticsearch + Cassandra (${THEHIVE_RAM} RAM)..."

    cat > "${OUTPUT_DIR}/06-thehive-stack.yaml" <<YAML
# ═══ Elasticsearch pour TheHive — Tenant ${TENANT_NAME} ═══
apiVersion: v1
kind: Service
metadata:
  name: thehive-es
  namespace: ${NAMESPACE}
spec:
  selector:
    app: thehive-es
  ports:
    - port: 9200
      targetPort: 9200
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: thehive-es
  namespace: ${NAMESPACE}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: thehive-es
  serviceName: thehive-es
  template:
    metadata:
      labels:
        app: thehive-es
    spec:
      initContainers:
      - name: sysctl
        image: busybox
        command: ["sysctl", "-w", "vm.max_map_count=262144"]
        securityContext:
          privileged: true
      containers:
      - name: elasticsearch
        image: docker.elastic.co/elasticsearch/elasticsearch:7.17.12
        resources:
          requests:
            memory: "${ES_RAM}"
            cpu: "100m"
          limits:
            memory: "${ES_RAM}"
            cpu: "500m"
        env:
          - name: discovery.type
            value: "single-node"
          - name: ES_JAVA_OPTS
            value: "-Xms${ES_JVM} -Xmx${ES_JVM}"
          - name: xpack.security.enabled
            value: "false"
        ports:
          - containerPort: 9200
        volumeMounts:
          - name: es-data
            mountPath: /usr/share/elasticsearch/data
  volumeClaimTemplates:
    - metadata:
        name: es-data
      spec:
        accessModes: ["ReadWriteOnce"]
        storageClassName: ${STORAGE_CLASS}
        resources:
          requests:
            storage: 2Gi
---
# ═══ Cassandra pour TheHive — Tenant ${TENANT_NAME} ═══
apiVersion: v1
kind: Service
metadata:
  name: cassandra
  namespace: ${NAMESPACE}
spec:
  selector:
    app: cassandra
  ports:
    - port: 9042
      targetPort: 9042
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: cassandra
  namespace: ${NAMESPACE}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: cassandra
  serviceName: cassandra
  template:
    metadata:
      labels:
        app: cassandra
    spec:
      containers:
      - name: cassandra
        image: cassandra:4.1
        resources:
          requests:
            memory: "${CASSANDRA_RAM}"
            cpu: "100m"
          limits:
            memory: "${CASSANDRA_RAM}"
            cpu: "500m"
        env:
          - name: MAX_HEAP_SIZE
            value: "${CASSANDRA_JVM}M"
          - name: HEAP_NEWSIZE
            value: "256M"
          - name: CASSANDRA_CLUSTER_NAME
            value: "thehive-${TENANT_NAME}"
        ports:
          - containerPort: 9042
        volumeMounts:
          - name: cassandra-data
            mountPath: /var/lib/cassandra
  volumeClaimTemplates:
    - metadata:
        name: cassandra-data
      spec:
        accessModes: ["ReadWriteOnce"]
        storageClassName: ${STORAGE_CLASS}
        resources:
          requests:
            storage: 2Gi
---
# ═══ TheHive — Tenant ${TENANT_NAME} ═══
apiVersion: v1
kind: Service
metadata:
  name: thehive
  namespace: ${NAMESPACE}
spec:
  selector:
    app: thehive
  ports:
    - port: 9000
      targetPort: 9000
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: thehive
  namespace: ${NAMESPACE}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: thehive
  template:
    metadata:
      labels:
        app: thehive
    spec:
      initContainers:
      - name: wait-cassandra
        image: busybox
        command: ['sh', '-c', 'until nc -z cassandra 9042; do echo "Attente Cassandra..."; sleep 5; done']
      - name: wait-es
        image: busybox
        command: ['sh', '-c', 'until nc -z thehive-es 9200; do echo "Attente ES..."; sleep 5; done']
      containers:
      - name: thehive
        image: strangebee/thehive:5.2
        resources:
          requests:
            memory: "${THEHIVE_RAM}"
            cpu: "250m"
          limits:
            memory: "${THEHIVE_RAM}"
            cpu: "1000m"
        env:
          - name: JVM_OPTS
            value: "-Xms${THEHIVE_JVM} -Xmx${THEHIVE_JVM}"
        ports:
          - containerPort: 9000
        command:
          - "/opt/thehive/entrypoint"
          - "--secret"
          - "pfe-secret-${TENANT_NAME}"
          - "--cql-hostnames"
          - "cassandra"
          - "--index-backend"
          - "elasticsearch"
          - "--es-hostnames"
          - "thehive-es"
          - "--cluster-min-nodes-count"
          - "1"
          - "--no-config-cortex"
YAML
    log_ok "TheHive + ES + Cassandra générés."
}

# ═══════════════════════════════════════════════════
# 7. CORTEX
# ═══════════════════════════════════════════════════
generate_cortex() {
    log_info "Génération : Cortex (${CORTEX_RAM} RAM)..."

    cat > "${OUTPUT_DIR}/07-cortex.yaml" <<YAML
# ═══ Cortex — Tenant ${TENANT_NAME} ═══
apiVersion: v1
kind: Service
metadata:
  name: cortex
  namespace: ${NAMESPACE}
spec:
  selector:
    app: cortex
  ports:
    - port: 9001
      targetPort: 9001
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: cortex
  namespace: ${NAMESPACE}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: cortex
  template:
    metadata:
      labels:
        app: cortex
    spec:
      containers:
      - name: cortex
        image: thehiveproject/cortex:3.1.7
        resources:
          requests:
            memory: "256Mi"
            cpu: "100m"
          limits:
            memory: "${CORTEX_RAM}"
            cpu: "500m"
        env:
          - name: es_uri
            value: "http://thehive-es:9200"
          - name: JAVA_OPTS
            value: "-Xms256m -Xmx256m"
        ports:
          - containerPort: 9001
        livenessProbe:
          httpGet:
            path: /api/status
            port: 9001
          initialDelaySeconds: 90
          periodSeconds: 30
          failureThreshold: 5
        readinessProbe:
          httpGet:
            path: /api/status
            port: 9001
          initialDelaySeconds: 60
          periodSeconds: 10
YAML
    log_ok "Cortex généré."
}

# ═══════════════════════════════════════════════════
# 8. OLLAMA + AI SOC BOT
# ═══════════════════════════════════════════════════
generate_ai_module() {
    log_info "Génération : Ollama + AI SOC Bot (modèle: ${OLLAMA_MODEL})..."

    cat > "${OUTPUT_DIR}/08-ollama.yaml" <<YAML
# ═══ Ollama (Moteur IA) — Tenant ${TENANT_NAME} ═══
apiVersion: v1
kind: Service
metadata:
  name: ollama
  namespace: ${NAMESPACE}
spec:
  selector:
    app: ollama
  ports:
    - port: 11434
      targetPort: 11434
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ollama
  namespace: ${NAMESPACE}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: ollama
  template:
    metadata:
      labels:
        app: ollama
    spec:
      containers:
      - name: ollama
        image: ollama/ollama:latest
        command: ["/bin/sh", "-c"]
        args: ["ollama serve & sleep 10 && ollama pull ${OLLAMA_MODEL} && wait"]
        ports:
          - containerPort: 11434
        resources:
          requests:
            memory: "256Mi"
            cpu: "250m"
          limits:
            memory: "${OLLAMA_RAM}"
            cpu: "1000m"
        volumeMounts:
          - name: ollama-storage
            mountPath: /root/.ollama
      volumes:
        - name: ollama-storage
          emptyDir: {}
YAML

    if [[ "${BOT_ENABLED}" == "true" ]]; then
        cat > "${OUTPUT_DIR}/09-ai-soc-bot.yaml" <<'BOTEOF'
# ═══ AI SOC Bot (Analyse N1/N2) — Tenant TENANT_PLACEHOLDER ═══
apiVersion: v1
kind: ConfigMap
metadata:
  name: ai-soc-bot-config
  namespace: NS_PLACEHOLDER
data:
  ai-soc-bot.py: |
    #!/usr/bin/env python3
    import time, json, urllib.request, os, sys
    THEHIVE_URL = os.environ.get('THEHIVE_URL', 'http://thehive:9000')
    THEHIVE_API_KEY = os.environ.get('THEHIVE_API_KEY', '')
    OLLAMA_URL = os.environ.get('OLLAMA_URL', 'http://ollama:11434/api/generate')
    OLLAMA_MODEL = os.environ.get('OLLAMA_MODEL', 'tinyllama')
    processed = set()
    PROMPT_N1 = "Tu es un analyste SOC N1. ALERTE: Titre={title}, Desc={desc}, Sev={sev}. Réponds: VERDICT:[VRAI_POSITIF/FAUX_POSITIF] URGENCE:[CRITIQUE/HAUTE/MOYENNE/BASSE] TYPE:[catégorie] JUSTIFICATION:[2 phrases]"
    PROMPT_N2 = "Tu es un analyste SOC N2. ALERTE: Titre={title}, Desc={desc}, N1={n1}. Réponds: IMPACT:[impact] CAUSE_RACINE:[cause] RECOMMANDATIONS: IMMÉDIAT:[action] COURT_TERME:[action] LONG_TERME:[prévention]"
    def get_alerts():
        try:
            req = urllib.request.Request(f"{THEHIVE_URL}/api/v1/query", method='POST')
            req.add_header('Authorization', f'Bearer {THEHIVE_API_KEY}')
            req.add_header('Content-Type', 'application/json')
            r = urllib.request.urlopen(req, json.dumps({"query":[{"_name":"listAlert"}]}).encode(), timeout=30)
            return json.loads(r.read())
        except: return []
    def ask_ai(prompt):
        try:
            req = urllib.request.Request(OLLAMA_URL)
            req.add_header('Content-Type', 'application/json')
            r = urllib.request.urlopen(req, json.dumps({"model":OLLAMA_MODEL,"prompt":prompt,"stream":False}).encode(), timeout=300)
            return json.loads(r.read()).get("response","")
        except: return None
    def main():
        sev_map = {1:'BASSE',2:'MOYENNE',3:'HAUTE',4:'CRITIQUE'}
        print(f"🤖 AI SOC Bot | {THEHIVE_URL} | {OLLAMA_MODEL}")
        while True:
            for a in get_alerts():
                aid = a.get('_id','')
                if not aid or aid in processed: continue
                d = a.get('description','')
                if "🤖 Analyse IA" in d: processed.add(aid); continue
                t, s = a.get('title','?'), sev_map.get(a.get('severity',2),'?')
                sd = d[:500]
                print(f"🚨 {t} ({s})")
                n1 = ask_ai(PROMPT_N1.format(title=t,desc=sd,sev=s))
                if not n1: continue
                n2 = ask_ai(PROMPT_N2.format(title=t,desc=sd,n1=n1)) if "VRAI" in (n1 or "").upper() else None
                analysis = f"\n\n---\n### 🤖 Analyse IA SOC\n#### N1\n```\n{n1}\n```\n"
                if n2: analysis += f"#### N2 (RCA)\n```\n{n2}\n```\n"
                try:
                    req = urllib.request.Request(f"{THEHIVE_URL}/api/v1/alert/{aid}", method='PATCH')
                    req.add_header('Authorization', f'Bearer {THEHIVE_API_KEY}')
                    req.add_header('Content-Type', 'application/json')
                    urllib.request.urlopen(req, json.dumps({"description": d+analysis}).encode(), timeout=30)
                    print(f"✅ {aid} enrichie")
                except Exception as e: print(f"❌ {e}")
                processed.add(aid)
            time.sleep(15)
    if __name__ == "__main__": main()
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ai-soc-bot
  namespace: NS_PLACEHOLDER
spec:
  replicas: 1
  selector:
    matchLabels:
      app: ai-soc-bot
  template:
    metadata:
      labels:
        app: ai-soc-bot
    spec:
      containers:
      - name: ai-soc-bot
        image: python:3.11-slim
        command: ["python3", "-u", "/app/ai-soc-bot.py"]
        env:
        - name: PYTHONUNBUFFERED
          value: "1"
        - name: THEHIVE_URL
          value: "http://thehive:9000"
        - name: OLLAMA_URL
          value: "http://ollama:11434/api/generate"
        - name: OLLAMA_MODEL
          value: "MODEL_PLACEHOLDER"
        - name: THEHIVE_API_KEY
          value: ""
        resources:
          requests:
            memory: "64Mi"
            cpu: "50m"
          limits:
            memory: "128Mi"
            cpu: "200m"
        volumeMounts:
        - name: bot-script
          mountPath: /app
      volumes:
      - name: bot-script
        configMap:
          name: ai-soc-bot-config
BOTEOF
        # Remplacer les placeholders
        sed -i "s/TENANT_PLACEHOLDER/${TENANT_NAME}/g" "${OUTPUT_DIR}/09-ai-soc-bot.yaml"
        sed -i "s/NS_PLACEHOLDER/${NAMESPACE}/g" "${OUTPUT_DIR}/09-ai-soc-bot.yaml"
        sed -i "s/MODEL_PLACEHOLDER/${OLLAMA_MODEL}/g" "${OUTPUT_DIR}/09-ai-soc-bot.yaml"
        log_ok "Ollama + AI SOC Bot générés."
    else
        log_warn "AI SOC Bot désactivé (--no-bot)."
        log_ok "Ollama seul généré."
    fi
}

# ═══════════════════════════════════════════════════
# 9. HPA (AUTO-SCALING)
# ═══════════════════════════════════════════════════
generate_hpa() {
    log_info "Génération : HPA Auto-scaling..."

    cat > "${OUTPUT_DIR}/10-hpa.yaml" <<YAML
# ═══ HPA Wazuh Manager — Tenant ${TENANT_NAME} ═══
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: wazuh-manager-hpa
  namespace: ${NAMESPACE}
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: StatefulSet
    name: wazuh-manager
  minReplicas: 1
  maxReplicas: 2
  metrics:
  - type: Resource
    resource:
      name: cpu
      target:
        type: Utilization
        averageUtilization: 80
YAML
    log_ok "HPA généré."
}

# ═══════════════════════════════════════════════════
# DÉPLOIEMENT
# ═══════════════════════════════════════════════════
deploy_manifests() {
    local manifest_count
    manifest_count=$(ls -1 "${OUTPUT_DIR}"/*.yaml | wc -l)

    echo ""
    log_info "═══════════════════════════════════════════"
    log_info " Déploiement de ${manifest_count} manifests pour '${TENANT_NAME}'"
    log_info "═══════════════════════════════════════════"
    echo ""

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_warn "Mode DRY-RUN : les manifests sont dans ${OUTPUT_DIR}/"
        ls -la "${OUTPUT_DIR}"/*.yaml
        echo ""
        log_info "Pour appliquer manuellement :"
        echo "  kubectl apply -f ${OUTPUT_DIR}/"
        return
    fi

    for manifest in "${OUTPUT_DIR}"/*.yaml; do
        local basename_f
        basename_f=$(basename "$manifest")
        log_info "Applying ${basename_f}..."
        if kubectl apply -f "$manifest" 2>&1; then
            log_ok "${basename_f} appliqué."
        else
            log_error "Échec de ${basename_f}"
        fi
    done

    echo ""
    log_ok "Tous les manifests ont été appliqués !"
}

# ═══════════════════════════════════════════════════
# ATTENTE ET VALIDATION
# ═══════════════════════════════════════════════════
wait_and_validate() {
    if [[ "${DRY_RUN}" == "true" ]]; then return; fi

    echo ""
    log_info "Attente du démarrage des pods (timeout: 5 min)..."
    log_info "Les images Docker vont être téléchargées, sois patient."
    echo ""

    # Attente progressive
    local max_wait=300
    local elapsed=0
    local interval=15

    while [[ $elapsed -lt $max_wait ]]; do
        local total
        local ready
        total=$(kubectl get pods -n "${NAMESPACE}" --no-headers 2>/dev/null | wc -l | tr -d ' ')
        ready=$(kubectl get pods -n "${NAMESPACE}" --no-headers 2>/dev/null | grep -c " Running " || true)
        ready=${ready:-0}

        echo -ne "\r  ${BLUE}[${elapsed}s/${max_wait}s]${NC} Pods prêts : ${GREEN}${ready}${NC}/${total}   "

        if [[ "$ready" -eq "$total" ]] && [[ "$total" -gt 0 ]]; then
            echo ""
            break
        fi

        sleep $interval
        elapsed=$((elapsed + interval))
    done

    echo ""
    echo ""
    log_info "État des pods du tenant '${TENANT_NAME}' :"
    kubectl get pods -n "${NAMESPACE}" -o wide
    echo ""
    log_info "Services exposés :"
    kubectl get svc -n "${NAMESPACE}"
}

# ═══════════════════════════════════════════════════
# RÉSUMÉ FINAL
# ═══════════════════════════════════════════════════
print_summary() {
    if [[ "${DRY_RUN}" == "true" ]]; then return; fi

    local dashboard_port
    dashboard_port=$(kubectl get svc wazuh-dashboard -n "${NAMESPACE}" -o jsonpath='{.spec.ports[0].nodePort}' 2>/dev/null || echo "N/A")

    echo -e "${CYAN}"
    echo "╔══════════════════════════════════════════════════════════════╗"
    echo "║              🎉 DÉPLOIEMENT TERMINÉ !                      ║"
    echo "╠══════════════════════════════════════════════════════════════╣"
    echo "║                                                            ║"
    echo "║  Tenant      : ${TENANT_NAME}"
    echo "║  Namespace   : ${NAMESPACE}"
    echo "║  Dashboard   : NodePort ${dashboard_port}"
    echo "║  Modèle IA   : ${OLLAMA_MODEL}"
    echo "║                                                            ║"
    echo "║  Accès rapide :                                            ║"
    echo "║    Wazuh Dashboard :                                       ║"
    echo "║      kubectl port-forward svc/wazuh-dashboard \\            ║"
    echo "║        -n ${NAMESPACE} 5601:5601                           ║"
    echo "║      → http://localhost:5601                               ║"
    echo "║                                                            ║"
    echo "║    TheHive :                                               ║"
    echo "║      kubectl port-forward svc/thehive \\                    ║"
    echo "║        -n ${NAMESPACE} 9000:9000                           ║"
    echo "║      → http://localhost:9000                               ║"
    echo "║                                                            ║"
    echo "║    Cortex :                                                ║"
    echo "║      kubectl port-forward svc/cortex \\                     ║"
    echo "║        -n ${NAMESPACE} 9001:9001                           ║"
    echo "║      → http://localhost:9001                               ║"
    echo "║                                                            ║"
    echo "║  Logs du Bot IA :                                          ║"
    echo "║    kubectl logs -l app=ai-soc-bot -n ${NAMESPACE} -f       ║"
    echo "║                                                            ║"
    echo "║  Supprimer ce tenant :                                     ║"
    echo "║    $0 --tenant-name ${TENANT_NAME} --delete                ║"
    echo "║                                                            ║"
    echo "╚══════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

# ═══════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════
main() {
    banner
    parse_args "$@"
    check_prerequisites

    if [[ "${DELETE_MODE}" == "true" ]]; then
        delete_tenant
        exit 0
    fi

    log_info "Configuration du tenant '${TENANT_NAME}' :"
    echo "  Namespace     : ${NAMESPACE}"
    echo "  Wazuh RAM     : ${WAZUH_RAM}"
    echo "  Indexer RAM   : ${INDEXER_RAM} (JVM: ${INDEXER_JVM})"
    echo "  TheHive RAM   : ${THEHIVE_RAM}"
    echo "  Ollama Model  : ${OLLAMA_MODEL}"
    echo "  AI Bot        : ${BOT_ENABLED}"
    echo "  StorageClass  : ${STORAGE_CLASS}"
    echo ""

    setup_output_dir
    generate_namespace_and_security
    generate_wazuh_indexer
    generate_wazuh_manager
    generate_wazuh_dashboard
    generate_suricata
    generate_thehive_stack
    generate_cortex
    generate_ai_module
    generate_hpa

    deploy_manifests
    wait_and_validate
    print_summary
}

main "$@"
