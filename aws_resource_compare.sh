#!/usr/bin/env bash

set -uo pipefail

# ============================================================
# AWS Resource Inventory Comparison
#
# Compares the current inventory with the latest previous run.
#
# Included:
#   1. EC2 instances
#   2. ECS clusters
#   3. ECS services
#   4. ECS running tasks
#   5. EKS clusters
#   6. EKS managed node groups
#   7. Kubernetes pods and containers, when kubectl is available
#
# Output:
#   aws_inventory/
#       snapshots/
#       reports/
#       latest/
# ============================================================

AWS_PROFILE="${AWS_PROFILE:-default}"
OUTPUT_DIR="${OUTPUT_DIR:-aws_inventory}"
REGIONS="${REGIONS:-all}"
KUBERNETES_INVENTORY="${KUBERNETES_INVENTORY:-true}"

TIMESTAMP="$(date -u +%Y%m%d_%H%M%S)"
SNAPSHOT_DIR="${OUTPUT_DIR}/snapshots/${TIMESTAMP}"
REPORT_DIR="${OUTPUT_DIR}/reports/${TIMESTAMP}"
LATEST_DIR="${OUTPUT_DIR}/latest"

mkdir -p "${SNAPSHOT_DIR}" "${REPORT_DIR}" "${LATEST_DIR}"

log() {
    printf '%s %s\n' "$(date -u '+%Y-%m-%d %H:%M:%S UTC')" "$*"
}

check_command() {
    command -v "$1" >/dev/null 2>&1
}

check_command aws || {
    echo "ERROR: AWS CLI is not installed or not available in PATH."
    exit 1
}

check_command jq || {
    echo "ERROR: jq is required."
    exit 1
}

AWS=(aws --profile "${AWS_PROFILE}" --no-cli-pager)

log "Checking AWS credentials for profile: ${AWS_PROFILE}"

if ! "${AWS[@]}" sts get-caller-identity >/dev/null 2>&1; then
    echo "ERROR: AWS credentials are not working for profile ${AWS_PROFILE}."
    exit 1
fi

ACCOUNT_ID="$("${AWS[@]}" sts get-caller-identity \
    --query Account \
    --output text)"

ACCOUNT_ARN="$("${AWS[@]}" sts get-caller-identity \
    --query Arn \
    --output text)"

printf '%s\n' "${ACCOUNT_ID}" > "${SNAPSHOT_DIR}/account_id.txt"
printf '%s\n' "${ACCOUNT_ARN}" > "${SNAPSHOT_DIR}/account_arn.txt"

if [[ "${REGIONS}" == "all" ]]; then
    mapfile -t REGION_LIST < <(
        "${AWS[@]}" ec2 describe-regions \
            --query 'Regions[].RegionName' \
            --output text |
        tr '\t' '\n' |
        sort -u
    )
else
    read -r -a REGION_LIST <<< "${REGIONS//,/ }"
fi

if [[ "${#REGION_LIST[@]}" -eq 0 ]]; then
    echo "ERROR: No AWS regions were found."
    exit 1
fi

log "Account: ${ACCOUNT_ID}"
log "Regions: ${REGION_LIST[*]}"

# ------------------------------------------------------------
# Initialize inventory files
# ------------------------------------------------------------

EC2_FILE="${SNAPSHOT_DIR}/ec2_instances.tsv"
ECS_CLUSTER_FILE="${SNAPSHOT_DIR}/ecs_clusters.tsv"
ECS_SERVICE_FILE="${SNAPSHOT_DIR}/ecs_services.tsv"
ECS_TASK_FILE="${SNAPSHOT_DIR}/ecs_tasks.tsv"
EKS_CLUSTER_FILE="${SNAPSHOT_DIR}/eks_clusters.tsv"
EKS_NODEGROUP_FILE="${SNAPSHOT_DIR}/eks_nodegroups.tsv"
K8S_POD_FILE="${SNAPSHOT_DIR}/kubernetes_pods.tsv"
K8S_CONTAINER_FILE="${SNAPSHOT_DIR}/kubernetes_containers.tsv"

printf 'ResourceKey\tAccountId\tRegion\tInstanceId\tName\tState\tInstanceType\tPrivateIp\tPublicIp\tAvailabilityZone\tLaunchTime\tPlatform\tVpcId\tSubnetId\n' > "${EC2_FILE}"

printf 'ResourceKey\tAccountId\tRegion\tClusterName\tClusterArn\tStatus\tRegisteredContainerInstances\tRunningTasks\tPendingTasks\tActiveServices\n' > "${ECS_CLUSTER_FILE}"

printf 'ResourceKey\tAccountId\tRegion\tClusterName\tServiceName\tServiceArn\tStatus\tLaunchType\tDesiredCount\tRunningCount\tPendingCount\tTaskDefinition\n' > "${ECS_SERVICE_FILE}"

printf 'ResourceKey\tAccountId\tRegion\tClusterName\tTaskId\tTaskArn\tGroup\tLaunchType\tLastStatus\tDesiredStatus\tTaskDefinition\tAvailabilityZone\tStartedAt\tContainerCount\n' > "${ECS_TASK_FILE}"

printf 'ResourceKey\tAccountId\tRegion\tClusterName\tClusterArn\tStatus\tVersion\tEndpoint\tCreatedAt\n' > "${EKS_CLUSTER_FILE}"

printf 'ResourceKey\tAccountId\tRegion\tClusterName\tNodegroupName\tNodegroupArn\tStatus\tCapacityType\tInstanceTypes\tMinSize\tDesiredSize\tMaxSize\tCreatedAt\n' > "${EKS_NODEGROUP_FILE}"

printf 'ResourceKey\tContext\tCluster\tNamespace\tPodName\tNodeName\tPhase\tPodIP\tCreatedAt\n' > "${K8S_POD_FILE}"

printf 'ResourceKey\tContext\tCluster\tNamespace\tPodName\tContainerName\tImage\tReady\tRestartCount\tContainerId\n' > "${K8S_CONTAINER_FILE}"

# ------------------------------------------------------------
# EC2 inventory
# ------------------------------------------------------------

collect_ec2() {
    local region="$1"

    log "Collecting EC2 inventory from ${region}"

    if ! "${AWS[@]}" ec2 describe-instances \
        --region "${region}" \
        --output json |
        jq -r \
            --arg account "${ACCOUNT_ID}" \
            --arg region "${region}" '
            .Reservations[].Instances[]? |
            [
                ("ec2|" + $account + "|" + $region + "|" + .InstanceId),
                $account,
                $region,
                .InstanceId,
                ((.Tags // [] |
                    map(select(.Key == "Name")) |
                    .[0].Value) // ""),
                (.State.Name // ""),
                (.InstanceType // ""),
                (.PrivateIpAddress // ""),
                (.PublicIpAddress // ""),
                (.Placement.AvailabilityZone // ""),
                (.LaunchTime // ""),
                (.PlatformDetails // .Platform // "Linux/UNIX"),
                (.VpcId // ""),
                (.SubnetId // "")
            ] |
            @tsv
            ' >> "${EC2_FILE}"; then

        log "WARNING: Unable to collect EC2 inventory from ${region}"
    fi
}

# ------------------------------------------------------------
# ECS inventory
# ------------------------------------------------------------

collect_ecs() {
    local region="$1"
    local cluster_arns
    local cluster_arn
    local cluster_name
    local service_arns
    local task_arns
    local chunk

    log "Collecting ECS inventory from ${region}"

    cluster_arns="$(
        "${AWS[@]}" ecs list-clusters \
            --region "${region}" \
            --query 'clusterArns[]' \
            --output text 2>/dev/null || true
    )"

    [[ -z "${cluster_arns}" || "${cluster_arns}" == "None" ]] && return 0

    read -r -a CLUSTER_ARRAY <<< "${cluster_arns}"

    for cluster_arn in "${CLUSTER_ARRAY[@]}"; do
        cluster_name="${cluster_arn##*/}"

        "${AWS[@]}" ecs describe-clusters \
            --region "${region}" \
            --clusters "${cluster_arn}" \
            --include TAGS \
            --output json 2>/dev/null |
        jq -r \
            --arg account "${ACCOUNT_ID}" \
            --arg region "${region}" '
            .clusters[]? |
            [
                ("ecs-cluster|" + $account + "|" + $region + "|" + .clusterArn),
                $account,
                $region,
                (.clusterName // ""),
                (.clusterArn // ""),
                (.status // ""),
                (.registeredContainerInstancesCount // 0),
                (.runningTasksCount // 0),
                (.pendingTasksCount // 0),
                (.activeServicesCount // 0)
            ] |
            @tsv
            ' >> "${ECS_CLUSTER_FILE}"

        # ECS services
        service_arns="$(
            "${AWS[@]}" ecs list-services \
                --region "${region}" \
                --cluster "${cluster_arn}" \
                --query 'serviceArns[]' \
                --output text 2>/dev/null || true
        )"

        if [[ -n "${service_arns}" && "${service_arns}" != "None" ]]; then
            read -r -a SERVICE_ARRAY <<< "${service_arns}"

            for ((i = 0; i < ${#SERVICE_ARRAY[@]}; i += 10)); do
                chunk=("${SERVICE_ARRAY[@]:i:10}")

                "${AWS[@]}" ecs describe-services \
                    --region "${region}" \
                    --cluster "${cluster_arn}" \
                    --services "${chunk[@]}" \
                    --output json 2>/dev/null |
                jq -r \
                    --arg account "${ACCOUNT_ID}" \
                    --arg region "${region}" \
                    --arg cluster "${cluster_name}" '
                    .services[]? |
                    [
                        ("ecs-service|" + $account + "|" + $region + "|" + .serviceArn),
                        $account,
                        $region,
                        $cluster,
                        (.serviceName // ""),
                        (.serviceArn // ""),
                        (.status // ""),
                        (.launchType // .capacityProviderStrategy[0].capacityProvider // ""),
                        (.desiredCount // 0),
                        (.runningCount // 0),
                        (.pendingCount // 0),
                        (.taskDefinition // "")
                    ] |
                    @tsv
                    ' >> "${ECS_SERVICE_FILE}"
            done
        fi

        # ECS running and pending tasks
        task_arns="$(
            "${AWS[@]}" ecs list-tasks \
                --region "${region}" \
                --cluster "${cluster_arn}" \
                --desired-status RUNNING \
                --query 'taskArns[]' \
                --output text 2>/dev/null || true
        )"

        if [[ -n "${task_arns}" && "${task_arns}" != "None" ]]; then
            read -r -a TASK_ARRAY <<< "${task_arns}"

            for ((i = 0; i < ${#TASK_ARRAY[@]}; i += 100)); do
                chunk=("${TASK_ARRAY[@]:i:100}")

                "${AWS[@]}" ecs describe-tasks \
                    --region "${region}" \
                    --cluster "${cluster_arn}" \
                    --tasks "${chunk[@]}" \
                    --include TAGS \
                    --output json 2>/dev/null |
                jq -r \
                    --arg account "${ACCOUNT_ID}" \
                    --arg region "${region}" \
                    --arg cluster "${cluster_name}" '
                    .tasks[]? |
                    [
                        ("ecs-task|" + $account + "|" + $region + "|" + .taskArn),
                        $account,
                        $region,
                        $cluster,
                        (.taskArn | split("/") | last),
                        (.taskArn // ""),
                        (.group // ""),
                        (.launchType // .capacityProviderName // ""),
                        (.lastStatus // ""),
                        (.desiredStatus // ""),
                        (.taskDefinitionArn // ""),
                        (.availabilityZone // ""),
                        (.startedAt // ""),
                        ((.containers // []) | length)
                    ] |
                    @tsv
                    ' >> "${ECS_TASK_FILE}"
            done
        fi
    done
}

# ------------------------------------------------------------
# EKS inventory
# ------------------------------------------------------------

collect_eks() {
    local region="$1"
    local clusters
    local cluster_name
    local nodegroups
    local nodegroup_name

    log "Collecting EKS inventory from ${region}"

    clusters="$(
        "${AWS[@]}" eks list-clusters \
            --region "${region}" \
            --query 'clusters[]' \
            --output text 2>/dev/null || true
    )"

    [[ -z "${clusters}" || "${clusters}" == "None" ]] && return 0

    read -r -a EKS_CLUSTER_ARRAY <<< "${clusters}"

    for cluster_name in "${EKS_CLUSTER_ARRAY[@]}"; do
        "${AWS[@]}" eks describe-cluster \
            --region "${region}" \
            --name "${cluster_name}" \
            --output json 2>/dev/null |
        jq -r \
            --arg account "${ACCOUNT_ID}" \
            --arg region "${region}" '
            .cluster |
            [
                ("eks-cluster|" + $account + "|" + $region + "|" + .arn),
                $account,
                $region,
                (.name // ""),
                (.arn // ""),
                (.status // ""),
                (.version // ""),
                (.endpoint // ""),
                (.createdAt // "")
            ] |
            @tsv
            ' >> "${EKS_CLUSTER_FILE}"

        nodegroups="$(
            "${AWS[@]}" eks list-nodegroups \
                --region "${region}" \
                --cluster-name "${cluster_name}" \
                --query 'nodegroups[]' \
                --output text 2>/dev/null || true
        )"

        if [[ -n "${nodegroups}" && "${nodegroups}" != "None" ]]; then
            read -r -a NODEGROUP_ARRAY <<< "${nodegroups}"

            for nodegroup_name in "${NODEGROUP_ARRAY[@]}"; do
                "${AWS[@]}" eks describe-nodegroup \
                    --region "${region}" \
                    --cluster-name "${cluster_name}" \
                    --nodegroup-name "${nodegroup_name}" \
                    --output json 2>/dev/null |
                jq -r \
                    --arg account "${ACCOUNT_ID}" \
                    --arg region "${region}" '
                    .nodegroup |
                    [
                        ("eks-nodegroup|" + $account + "|" + $region + "|" +
                            .nodegroupArn),
                        $account,
                        $region,
                        (.clusterName // ""),
                        (.nodegroupName // ""),
                        (.nodegroupArn // ""),
                        (.status // ""),
                        (.capacityType // ""),
                        ((.instanceTypes // []) | join(",")),
                        (.scalingConfig.minSize // 0),
                        (.scalingConfig.desiredSize // 0),
                        (.scalingConfig.maxSize // 0),
                        (.createdAt // "")
                    ] |
                    @tsv
                    ' >> "${EKS_NODEGROUP_FILE}"
            done
        fi
    done
}

# ------------------------------------------------------------
# Kubernetes pod and container inventory
# ------------------------------------------------------------

collect_kubernetes() {
    if [[ "${KUBERNETES_INVENTORY}" != "true" ]]; then
        log "Kubernetes pod/container inventory disabled."
        return 0
    fi

    if ! check_command kubectl; then
        log "kubectl not found. Skipping Kubernetes pods and containers."
        return 0
    fi

    local contexts
    local context
    local cluster

    contexts="$(kubectl config get-contexts -o name 2>/dev/null || true)"

    if [[ -z "${contexts}" ]]; then
        log "No kubectl contexts found."
        return 0
    fi

    while IFS= read -r context; do
        [[ -z "${context}" ]] && continue

        cluster="$(
            kubectl config view \
                -o jsonpath="{.contexts[?(@.name==\"${context}\")].context.cluster}" \
                2>/dev/null || true
        )"

        log "Collecting Kubernetes resources from context ${context}"

        if ! kubectl --context "${context}" get pods \
            --all-namespaces \
            -o json >/tmp/k8s_pods_"${TIMESTAMP}".json 2>/dev/null; then
            log "WARNING: Cannot access Kubernetes context ${context}"
            continue
        fi

        jq -r \
            --arg context "${context}" \
            --arg cluster "${cluster}" '
            .items[]? |
            [
                ("k8s-pod|" + $context + "|" +
                    .metadata.namespace + "|" + .metadata.uid),
                $context,
                $cluster,
                (.metadata.namespace // ""),
                (.metadata.name // ""),
                (.spec.nodeName // ""),
                (.status.phase // ""),
                (.status.podIP // ""),
                (.metadata.creationTimestamp // "")
            ] |
            @tsv
            ' /tmp/k8s_pods_"${TIMESTAMP}".json >> "${K8S_POD_FILE}"

        jq -r \
            --arg context "${context}" \
            --arg cluster "${cluster}" '
            .items[]? as $pod |
            ($pod.status.containerStatuses // [])[]? |
            [
                ("k8s-container|" + $context + "|" +
                    $pod.metadata.namespace + "|" +
                    $pod.metadata.uid + "|" + .name),
                $context,
                $cluster,
                ($pod.metadata.namespace // ""),
                ($pod.metadata.name // ""),
                (.name // ""),
                (.image // ""),
                ((.ready // false) | tostring),
                ((.restartCount // 0) | tostring),
                (.containerID // "")
            ] |
            @tsv
            ' /tmp/k8s_pods_"${TIMESTAMP}".json >> "${K8S_CONTAINER_FILE}"

    done <<< "${contexts}"

    rm -f /tmp/k8s_pods_"${TIMESTAMP}".json
}

# ------------------------------------------------------------
# Collect each AWS region
# ------------------------------------------------------------

for region in "${REGION_LIST[@]}"; do
    collect_ec2 "${region}"
    collect_ecs "${region}"
    collect_eks "${region}"
done

collect_kubernetes

# Sort files while retaining headers
for file in \
    "${EC2_FILE}" \
    "${ECS_CLUSTER_FILE}" \
    "${ECS_SERVICE_FILE}" \
    "${ECS_TASK_FILE}" \
    "${EKS_CLUSTER_FILE}" \
    "${EKS_NODEGROUP_FILE}" \
    "${K8S_POD_FILE}" \
    "${K8S_CONTAINER_FILE}"
do
    {
        head -n 1 "${file}"
        tail -n +2 "${file}" | sort -t $'\t' -k1,1
    } > "${file}.sorted"

    mv "${file}.sorted" "${file}"
done

# ------------------------------------------------------------
# Locate previous snapshot
# ------------------------------------------------------------

PREVIOUS_SNAPSHOT="$(
    find "${OUTPUT_DIR}/snapshots" \
        -mindepth 1 \
        -maxdepth 1 \
        -type d \
        ! -path "${SNAPSHOT_DIR}" \
        -printf '%f\n' 2>/dev/null |
    sort |
    tail -n 1
)"

compare_file() {
    local current_file="$1"
    local previous_file="$2"
    local resource_name="$3"
    local output_prefix="$4"

    local current_data
    local previous_data

    current_data="${REPORT_DIR}/${output_prefix}_current_data.tsv"
    previous_data="${REPORT_DIR}/${output_prefix}_previous_data.tsv"

    tail -n +2 "${current_file}" | sort -t $'\t' -k1,1 > "${current_data}"

    if [[ -f "${previous_file}" ]]; then
        tail -n +2 "${previous_file}" |
            sort -t $'\t' -k1,1 > "${previous_data}"
    else
        : > "${previous_data}"
    fi

    # Newly added resource keys
    join -t $'\t' -v 1 \
        "${current_data}" \
        "${previous_data}" \
        > "${REPORT_DIR}/${output_prefix}_added.tsv" || true

    # Removed resource keys
    join -t $'\t' -v 2 \
        "${current_data}" \
        "${previous_data}" \
        > "${REPORT_DIR}/${output_prefix}_removed.tsv" || true

    # Existing keys whose details changed
    join -t $'\t' \
        "${current_data}" \
        "${previous_data}" |
    awk -F '\t' '
        {
            current = ""
            previous = ""

            fields = NF
            half = int((fields + 1) / 2)

            for (i = 2; i <= half; i++) {
                current = current (i == 2 ? "" : FS) $i
            }

            for (i = half + 1; i <= fields; i++) {
                previous = previous (i == half + 1 ? "" : FS) $i
            }

            if (current != previous) {
                print $0
            }
        }
    ' > "${REPORT_DIR}/${output_prefix}_changed.tsv" || true

    local added_count
    local removed_count
    local changed_count

    added_count="$(wc -l < "${REPORT_DIR}/${output_prefix}_added.tsv")"
    removed_count="$(wc -l < "${REPORT_DIR}/${output_prefix}_removed.tsv")"
    changed_count="$(wc -l < "${REPORT_DIR}/${output_prefix}_changed.tsv")"

    printf '%-25s Added: %-5s Removed: %-5s Changed: %-5s\n' \
        "${resource_name}" \
        "${added_count}" \
        "${removed_count}" \
        "${changed_count}" |
    tee -a "${REPORT_DIR}/summary.txt"

    rm -f "${current_data}" "${previous_data}"
}

printf 'AWS resource comparison\n' > "${REPORT_DIR}/summary.txt"
printf 'Account: %s\n' "${ACCOUNT_ID}" >> "${REPORT_DIR}/summary.txt"
printf 'Current snapshot: %s\n' "${TIMESTAMP}" >> "${REPORT_DIR}/summary.txt"

if [[ -n "${PREVIOUS_SNAPSHOT}" ]]; then
    PREVIOUS_DIR="${OUTPUT_DIR}/snapshots/${PREVIOUS_SNAPSHOT}"

    printf 'Previous snapshot: %s\n\n' \
        "${PREVIOUS_SNAPSHOT}" >> "${REPORT_DIR}/summary.txt"

    compare_file \
        "${EC2_FILE}" \
        "${PREVIOUS_DIR}/ec2_instances.tsv" \
        "EC2 instances" \
        "ec2"

    compare_file \
        "${ECS_CLUSTER_FILE}" \
        "${PREVIOUS_DIR}/ecs_clusters.tsv" \
        "ECS clusters" \
        "ecs_clusters"

    compare_file \
        "${ECS_SERVICE_FILE}" \
        "${PREVIOUS_DIR}/ecs_services.tsv" \
        "ECS services" \
        "ecs_services"

    compare_file \
        "${ECS_TASK_FILE}" \
        "${PREVIOUS_DIR}/ecs_tasks.tsv" \
        "ECS tasks" \
        "ecs_tasks"

    compare_file \
        "${EKS_CLUSTER_FILE}" \
        "${PREVIOUS_DIR}/eks_clusters.tsv" \
        "EKS clusters" \
        "eks_clusters"

    compare_file \
        "${EKS_NODEGROUP_FILE}" \
        "${PREVIOUS_DIR}/eks_nodegroups.tsv" \
        "EKS node groups" \
        "eks_nodegroups"

    compare_file \
        "${K8S_POD_FILE}" \
        "${PREVIOUS_DIR}/kubernetes_pods.tsv" \
        "Kubernetes pods" \
        "kubernetes_pods"

    compare_file \
        "${K8S_CONTAINER_FILE}" \
        "${PREVIOUS_DIR}/kubernetes_containers.tsv" \
        "Kubernetes containers" \
        "kubernetes_containers"
else
    printf 'Previous snapshot: Not available\n\n' \
        >> "${REPORT_DIR}/summary.txt"

    printf '%s\n' \
        "This is the first run. Current inventory has been saved as the baseline." \
        >> "${REPORT_DIR}/summary.txt"
fi

# Update latest folder
rm -rf "${LATEST_DIR:?}/"*
cp -a "${SNAPSHOT_DIR}/." "${LATEST_DIR}/"

log "Inventory completed."
log "Snapshot: ${SNAPSHOT_DIR}"
log "Report: ${REPORT_DIR}"

echo
cat "${REPORT_DIR}/summary.txt"
