#!/usr/bin/env bash

set -uo pipefail

# ============================================================
# AWS API Gateway and Lambda RCA Script
#
# Checks:
#   1. API Gateway 4XX/5XX, Count, Latency, IntegrationLatency
#   2. API endpoint requests
#   3. Top source IP addresses
#   4. Invalid endpoint requests: null, undefined, missing ID
#   5. Authentication failures: 401 and 403
#   6. Lambda errors and timeouts
#   7. MongoDB/database connectivity errors
#   8. Lambda Errors, Duration and Throttles metrics
#
# Requirements:
#   - AWS CLI v2
#   - jq
#   - bash
#
# Usage:
#   ./aws-api-rca.sh \
#       --endpoint "/partnerequipmentdata" \
#       --hours 2 \
#       --api-name demandresponse \
#       --stage production \
#       --api-log-group "/aws/apigateway/demandresponse-production" \
#       --lambda-function demandresponse \
#       --region us-east-1 \
#       --profile default
# ============================================================

set -o pipefail

# ------------------------------------------------------------
# Default configuration
# ------------------------------------------------------------

ENDPOINT=""
HOURS=""
API_NAME="demandresponse"
STAGE="production"
API_LOG_GROUP=""
LAMBDA_FUNCTION=""
LAMBDA_LOG_GROUP=""
REGION="${AWS_REGION:-us-east-1}"
AWS_PROFILE=""
OUTPUT_ROOT="./aws-api-rca-reports"
POLL_INTERVAL=3
QUERY_TIMEOUT=300

# ------------------------------------------------------------
# Colors
# ------------------------------------------------------------

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

info() {
    echo -e "${BLUE}[INFO]${NC} $*"
}

success() {
    echo -e "${GREEN}[OK]${NC} $*"
}

warning() {
    echo -e "${YELLOW}[WARNING]${NC} $*"
}

error() {
    echo -e "${RED}[ERROR]${NC} $*" >&2
}

section() {
    echo
    echo -e "${CYAN}============================================================${NC}"
    echo -e "${CYAN}$*${NC}"
    echo -e "${CYAN}============================================================${NC}"
}

usage() {
    cat <<'EOF'
AWS API Gateway and Lambda RCA Script

Required arguments:

  --endpoint ENDPOINT
      API endpoint to investigate.
      Example: /partnerequipmentdata

  --hours HOURS
      Number of previous hours to investigate.
      Example: 2, 12, 24

Recommended arguments:

  --api-name NAME
      API Gateway API name.
      Default: demandresponse

  --stage STAGE
      API Gateway stage.
      Default: production

  --api-log-group LOG_GROUP
      API Gateway access/execution log group.
      Example:
      API-Gateway-Execution-Logs_abc123/production

  --lambda-function FUNCTION
      Lambda function name.
      Example: demandresponse

Optional arguments:

  --lambda-log-group LOG_GROUP
      Lambda log group.
      If omitted, /aws/lambda/<lambda-function> is used.

  --region REGION
      AWS region.
      Default: us-east-1

  --profile PROFILE
      AWS CLI profile.
      Example: default

  --output-dir DIRECTORY
      Parent output directory.
      Default: ./aws-api-rca-reports

  --help
      Display this help.

Example:

  ./aws-api-rca.sh \
      --endpoint "/partnerequipmentdata" \
      --hours 2 \
      --api-name demandresponse \
      --stage production \
      --api-log-group "API-Gateway-Execution-Logs_abc123/production" \
      --lambda-function demandresponse \
      --region us-east-1 \
      --profile default

For the previous 24 hours:

  ./aws-api-rca.sh \
      --endpoint "/partnerequipmentdata" \
      --hours 24 \
      --api-name demandresponse \
      --stage production \
      --api-log-group "API-Gateway-Execution-Logs_abc123/production" \
      --lambda-function demandresponse \
      --region us-east-1
EOF
}

# ------------------------------------------------------------
# Parse input arguments
# ------------------------------------------------------------

while [[ $# -gt 0 ]]; do
    case "$1" in
        --endpoint)
            ENDPOINT="${2:-}"
            shift 2
            ;;
        --hours)
            HOURS="${2:-}"
            shift 2
            ;;
        --api-name)
            API_NAME="${2:-}"
            shift 2
            ;;
        --stage)
            STAGE="${2:-}"
            shift 2
            ;;
        --api-log-group)
            API_LOG_GROUP="${2:-}"
            shift 2
            ;;
        --lambda-function)
            LAMBDA_FUNCTION="${2:-}"
            shift 2
            ;;
        --lambda-log-group)
            LAMBDA_LOG_GROUP="${2:-}"
            shift 2
            ;;
        --region)
            REGION="${2:-}"
            shift 2
            ;;
        --profile)
            AWS_PROFILE="${2:-}"
            shift 2
            ;;
        --output-dir)
            OUTPUT_ROOT="${2:-}"
            shift 2
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            error "Unknown argument: $1"
            usage
            exit 1
            ;;
    esac
done

# ------------------------------------------------------------
# Validate dependencies
# ------------------------------------------------------------

for command_name in aws jq date; do
    if ! command -v "${command_name}" >/dev/null 2>&1; then
        error "Required command not found: ${command_name}"
        exit 1
    fi
done

# ------------------------------------------------------------
# Validate arguments
# ------------------------------------------------------------

if [[ -z "${ENDPOINT}" ]]; then
    error "--endpoint is required."
    usage
    exit 1
fi

if [[ -z "${HOURS}" ]]; then
    error "--hours is required."
    usage
    exit 1
fi

if ! [[ "${HOURS}" =~ ^[0-9]+$ ]] || [[ "${HOURS}" -le 0 ]]; then
    error "--hours must be a positive integer."
    exit 1
fi

if [[ "${ENDPOINT}" != /* ]]; then
    ENDPOINT="/${ENDPOINT}"
fi

# Remove trailing slash for consistent matching
if [[ "${ENDPOINT}" != "/" ]]; then
    ENDPOINT="${ENDPOINT%/}"
fi

if [[ -n "${LAMBDA_FUNCTION}" && -z "${LAMBDA_LOG_GROUP}" ]]; then
    LAMBDA_LOG_GROUP="/aws/lambda/${LAMBDA_FUNCTION}"
fi

# ------------------------------------------------------------
# Build reusable AWS CLI arguments
# ------------------------------------------------------------

AWS_ARGS=(--region "${REGION}" --no-cli-pager)

if [[ -n "${AWS_PROFILE}" ]]; then
    AWS_ARGS+=(--profile "${AWS_PROFILE}")
fi

# ------------------------------------------------------------
# Time configuration
# CloudWatch Logs Insights requires epoch seconds.
# ------------------------------------------------------------

END_EPOCH="$(date -u +%s)"
START_EPOCH="$((END_EPOCH - HOURS * 3600))"

START_ISO="$(date -u -d "@${START_EPOCH}" '+%Y-%m-%dT%H:%M:%SZ')"
END_ISO="$(date -u -d "@${END_EPOCH}" '+%Y-%m-%dT%H:%M:%SZ')"

TIMESTAMP="$(date -u '+%Y%m%d_%H%M%S')"
SAFE_ENDPOINT="$(echo "${ENDPOINT}" | sed 's#^/##; s#[^A-Za-z0-9._-]#_#g')"

if [[ -z "${SAFE_ENDPOINT}" ]]; then
    SAFE_ENDPOINT="root"
fi

OUTPUT_DIR="${OUTPUT_ROOT}/${API_NAME}_${SAFE_ENDPOINT}_${TIMESTAMP}"
mkdir -p "${OUTPUT_DIR}"

# ------------------------------------------------------------
# Validate AWS credentials
# ------------------------------------------------------------

section "AWS Credential Validation"

if ! CALLER_IDENTITY="$(aws sts get-caller-identity \
    "${AWS_ARGS[@]}" \
    --output json 2>"${OUTPUT_DIR}/sts-error.log")"; then

    error "Unable to authenticate to AWS."
    cat "${OUTPUT_DIR}/sts-error.log"
    exit 1
fi

echo "${CALLER_IDENTITY}" | jq .
success "AWS credentials are valid."

# ------------------------------------------------------------
# Check whether a log group exists
# ------------------------------------------------------------

log_group_exists() {
    local log_group="$1"
    local result

    result="$(aws logs describe-log-groups \
        "${AWS_ARGS[@]}" \
        --log-group-name-prefix "${log_group}" \
        --query "logGroups[?logGroupName=='${log_group}'].logGroupName" \
        --output text 2>/dev/null || true)"

    [[ "${result}" == "${log_group}" ]]
}

# ------------------------------------------------------------
# Run a CloudWatch Logs Insights query
# ------------------------------------------------------------

run_logs_query() {
    local query_name="$1"
    local log_group="$2"
    local query_string="$3"
    local output_file="${OUTPUT_DIR}/${query_name}.json"
    local text_file="${OUTPUT_DIR}/${query_name}.txt"
    local query_id
    local status
    local elapsed=0

    info "Running Logs Insights query: ${query_name}"

    if ! log_group_exists "${log_group}"; then
        warning "Log group not found: ${log_group}"
        echo "{\"status\":\"LogGroupNotFound\",\"logGroup\":\"${log_group}\"}" \
            > "${output_file}"
        return 0
    fi

    query_id="$(aws logs start-query \
        "${AWS_ARGS[@]}" \
        --log-group-name "${log_group}" \
        --start-time "${START_EPOCH}" \
        --end-time "${END_EPOCH}" \
        --query-string "${query_string}" \
        --query 'queryId' \
        --output text 2>"${OUTPUT_DIR}/${query_name}-error.log")"

    if [[ -z "${query_id}" || "${query_id}" == "None" ]]; then
        warning "Unable to start query: ${query_name}"
        cat "${OUTPUT_DIR}/${query_name}-error.log"
        return 0
    fi

    while true; do
        aws logs get-query-results \
            "${AWS_ARGS[@]}" \
            --query-id "${query_id}" \
            --output json > "${output_file}"

        status="$(jq -r '.status' "${output_file}")"

        case "${status}" in
            Complete)
                break
                ;;
            Failed|Cancelled|Timeout|Unknown)
                warning "Query ${query_name} ended with status: ${status}"
                break
                ;;
            *)
                sleep "${POLL_INTERVAL}"
                elapsed=$((elapsed + POLL_INTERVAL))

                if [[ "${elapsed}" -ge "${QUERY_TIMEOUT}" ]]; then
                    warning "Query ${query_name} exceeded ${QUERY_TIMEOUT} seconds."
                    aws logs stop-query \
                        "${AWS_ARGS[@]}" \
                        --query-id "${query_id}" >/dev/null 2>&1 || true
                    break
                fi
                ;;
        esac
    done

    jq -r '
        .results[]?
        | map(select(.field != "@ptr") | .value)
        | @tsv
    ' "${output_file}" > "${text_file}"

    local matched
    matched="$(jq -r '.statistics.recordsMatched // 0' "${output_file}")"

    success "${query_name}: ${matched} records matched."
}

# ------------------------------------------------------------
# Retrieve a CloudWatch metric
# ------------------------------------------------------------

get_metric() {
    local namespace="$1"
    local metric_name="$2"
    local statistic="$3"
    local dimensions="$4"
    local output_name="$5"
    local unit="${6:-}"

    local output_file="${OUTPUT_DIR}/${output_name}.json"
    local unit_args=()

    if [[ -n "${unit}" ]]; then
        unit_args=(--unit "${unit}")
    fi

    info "Retrieving metric: ${namespace}/${metric_name}"

    if ! aws cloudwatch get-metric-statistics \
        "${AWS_ARGS[@]}" \
        --namespace "${namespace}" \
        --metric-name "${metric_name}" \
        --dimensions ${dimensions} \
        --start-time "${START_ISO}" \
        --end-time "${END_ISO}" \
        --period 300 \
        --statistics "${statistic}" \
        "${unit_args[@]}" \
        --output json > "${output_file}" 2>"${OUTPUT_DIR}/${output_name}-error.log"; then

        warning "Unable to retrieve metric: ${metric_name}"
        cat "${OUTPUT_DIR}/${output_name}-error.log"
        return 0
    fi

    success "Saved metric: ${output_file}"
}

# ------------------------------------------------------------
# Create report metadata
# ------------------------------------------------------------

cat > "${OUTPUT_DIR}/report-metadata.json" <<EOF
{
  "apiName": "${API_NAME}",
  "stage": "${STAGE}",
  "endpoint": "${ENDPOINT}",
  "hours": ${HOURS},
  "startTimeUTC": "${START_ISO}",
  "endTimeUTC": "${END_ISO}",
  "region": "${REGION}",
  "apiLogGroup": "${API_LOG_GROUP}",
  "lambdaFunction": "${LAMBDA_FUNCTION}",
  "lambdaLogGroup": "${LAMBDA_LOG_GROUP}"
}
EOF

section "RCA Configuration"

echo "API name          : ${API_NAME}"
echo "Stage             : ${STAGE}"
echo "Endpoint          : ${ENDPOINT}"
echo "Time range        : Last ${HOURS} hour(s)"
echo "Start UTC         : ${START_ISO}"
echo "End UTC           : ${END_ISO}"
echo "Region            : ${REGION}"
echo "API log group     : ${API_LOG_GROUP:-Not supplied}"
echo "Lambda function   : ${LAMBDA_FUNCTION:-Not supplied}"
echo "Lambda log group  : ${LAMBDA_LOG_GROUP:-Not supplied}"
echo "Output directory  : ${OUTPUT_DIR}"

# ============================================================
# API Gateway metrics
# ============================================================

section "API Gateway Metrics"

API_DIMENSIONS="Name=ApiName,Value=${API_NAME} Name=Stage,Value=${STAGE}"

get_metric \
    "AWS/ApiGateway" \
    "4XXError" \
    "Sum" \
    "${API_DIMENSIONS}" \
    "metric-apigateway-4xx"

get_metric \
    "AWS/ApiGateway" \
    "5XXError" \
    "Sum" \
    "${API_DIMENSIONS}" \
    "metric-apigateway-5xx"

get_metric \
    "AWS/ApiGateway" \
    "Count" \
    "Sum" \
    "${API_DIMENSIONS}" \
    "metric-apigateway-count"

get_metric \
    "AWS/ApiGateway" \
    "Latency" \
    "Average" \
    "${API_DIMENSIONS}" \
    "metric-apigateway-latency" \
    "Milliseconds"

get_metric \
    "AWS/ApiGateway" \
    "IntegrationLatency" \
    "Average" \
    "${API_DIMENSIONS}" \
    "metric-apigateway-integration-latency" \
    "Milliseconds"

# ============================================================
# API Gateway log analysis
# ============================================================

if [[ -n "${API_LOG_GROUP}" ]]; then
    section "API Gateway Log Analysis"

    # General endpoint errors
    API_ERROR_QUERY=$(cat <<EOF
fields @timestamp, @message
| filter @message like /${SAFE_ENDPOINT}/
| filter @message like /400|401|403|404|429|500|502|503|504/
| sort @timestamp desc
| limit 1000
EOF
)