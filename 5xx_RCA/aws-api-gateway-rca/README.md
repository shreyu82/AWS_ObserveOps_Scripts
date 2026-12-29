# AWS API Gateway 5xx RCA report

This project collects CloudWatch metrics and CloudWatch Logs for the REST API named demandresponse in production, filtered to the /partnerequipmentdata/_id resource, and writes the result to an HTML report.

## Target filter

- API name: demandresponse
- Stage: production
- Resource: /partnerequipmentdata/_id

## Prerequisites

1. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

2. Ensure AWS credentials are set up with permissions for CloudWatch Metrics and Logs Insights.

## Run the script

```bash
python src/main.py --api-name demandresponse --stage production --resource "/partnerequipmentdata/_id" --hours 1 --output output/api_gateway_5xx_report.html
```

Optional environment variables:

```bash
export AWS_REGION=us-east-1
export API_NAME=demandresponse
export API_STAGE=production
export API_RESOURCE="/partnerequipmentdata/_id"
export REPORT_OUTPUT=output/api_gateway_5xx_report.html
python src/main.py
```

## Output

The script creates an HTML report file at the output path and prints the resolved file location. The report includes the metric summary, 5xx rate, and relevant log entries for the target API.

## Notes

- If AWS credentials or access are not configured in this environment, the script still generates the HTML report with an error message rather than failing silently.
- The default filters are set to the exact production demandresponse path you provided.