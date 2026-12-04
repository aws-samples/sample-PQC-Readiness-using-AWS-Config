#!/bin/bash

# CloudFront PQC/Legacy TLS rules: standalone stack, us-east-1 only (CloudFront is a global service).
# Independent of deploy-per-regions.sh; does not touch the regional ELB/API Gateway stacks.
#
# Usage: ./deploy-cloudfront.sh [alias-suffix]
#   alias-suffix (optional): only evaluate distributions whose alias ends with it, e.g. .example.com

set -e

REGION="us-east-1"
STACK_NAME="pqc-cloudfront-scanner"
ALIAS_SUFFIX="${1:-}"

cd "$(dirname "$0")"

# Rules can be created without a recorder, but Config does not run them until one exists
if [ -z "$(aws configservice describe-configuration-recorders --region "$REGION" --query 'ConfigurationRecorders[].name' --output text)" ]; then
    echo "[WARNING] No AWS Config recorder in $REGION: rules will be created but not evaluated until Config is enabled there." >&2
fi

sam build -t template-cloudfront.yaml
sam deploy -t template-cloudfront.yaml --region "$REGION" --stack-name "$STACK_NAME" \
    --resolve-s3 --capabilities CAPABILITY_IAM --no-confirm-changeset --no-fail-on-empty-changeset \
    ${ALIAS_SUFFIX:+--parameter-overrides "AliasSuffix=$ALIAS_SUFFIX"}

# Trigger first evaluation instead of waiting for the 24h schedule
aws configservice start-config-rules-evaluation --region "$REGION" \
    --config-rule-names pqc-cloudfront-pqc-compliance pqc-cloudfront-legacy-tls \
    || echo "[WARNING] Could not trigger evaluation now; rules run on their 24h schedule." >&2

echo "Done. Check: aws configservice get-compliance-details-by-config-rule --region $REGION --config-rule-name pqc-cloudfront-pqc-compliance"
