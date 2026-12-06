#!/usr/bin/env bash
# One-time GCP setup for the passkey login service. Safe to re-run: existing resources are kept.
#
#   ./infra/gcp/setup.sh bootstrap <project-id> <github-owner/repo> [region]
#   ./infra/gcp/setup.sh schedule  <project-id> [region]     # after the first deploy
#
# Cost note: everything here scales to zero except the Cloud SQL instance (smallest tier).
set -euo pipefail

cmd=${1:?usage: setup.sh bootstrap|schedule ...}
PROJECT_ID=${2:?project id required}

exists() { "$@" >/dev/null 2>&1; }

bootstrap() {
  local repo=${1:?github owner/repo required}
  local region=${2:-europe-west3}
  local number
  number=$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')
  gcloud config set project "$PROJECT_ID" >/dev/null

  echo "==> Enabling APIs"
  gcloud services enable run.googleapis.com sqladmin.googleapis.com artifactregistry.googleapis.com \
    secretmanager.googleapis.com iamcredentials.googleapis.com cloudscheduler.googleapis.com

  echo "==> Artifact Registry"
  exists gcloud artifacts repositories describe passkey --location "$region" ||
    gcloud artifacts repositories create passkey --repository-format docker --location "$region"

  echo "==> Cloud SQL (Postgres 17, smallest tier, no authorised networks: connector only)"
  exists gcloud sql instances describe passkey-db ||
    gcloud sql instances create passkey-db --database-version POSTGRES_17 --edition ENTERPRISE \
      --tier db-f1-micro --region "$region" --storage-size 10 --availability-type zonal \
      --backup-start-time 02:00
  exists gcloud sql databases describe passkey --instance passkey-db ||
    gcloud sql databases create passkey --instance passkey-db

  echo "==> Secrets (generated here, never printed)"
  if ! exists gcloud secrets describe db-password; then
    local password
    password=$(openssl rand -base64 32 | tr -d '\n')
    gcloud sql users create passkey --instance passkey-db --password "$password"
    printf '%s' "$password" | gcloud secrets create db-password --data-file=- --replication-policy automatic
  fi
  exists gcloud secrets describe email-enc-key ||
    openssl rand -base64 32 | tr -d '\n' | gcloud secrets create email-enc-key --data-file=- --replication-policy automatic

  echo "==> Service accounts (least privilege)"
  local runtime="passkey-runtime@${PROJECT_ID}.iam.gserviceaccount.com"
  local deployer="passkey-deployer@${PROJECT_ID}.iam.gserviceaccount.com"
  exists gcloud iam service-accounts describe "$runtime" ||
    gcloud iam service-accounts create passkey-runtime --display-name "Passkey service runtime"
  exists gcloud iam service-accounts describe "$deployer" ||
    gcloud iam service-accounts create passkey-deployer --display-name "Passkey GitHub deployer"

  # Runtime: connect to Cloud SQL and read its two secrets. Nothing else.
  gcloud projects add-iam-policy-binding "$PROJECT_ID" --member "serviceAccount:$runtime" \
    --role roles/cloudsql.client --condition None >/dev/null
  for secret in db-password email-enc-key; do
    gcloud secrets add-iam-policy-binding "$secret" --member "serviceAccount:$runtime" \
      --role roles/secretmanager.secretAccessor >/dev/null
  done

  # Deployer: push images, deploy Cloud Run, act as the runtime account.
  gcloud artifacts repositories add-iam-policy-binding passkey --location "$region" \
    --member "serviceAccount:$deployer" --role roles/artifactregistry.writer >/dev/null
  gcloud projects add-iam-policy-binding "$PROJECT_ID" --member "serviceAccount:$deployer" \
    --role roles/run.admin --condition None >/dev/null
  gcloud iam service-accounts add-iam-policy-binding "$runtime" --member "serviceAccount:$deployer" \
    --role roles/iam.serviceAccountUser >/dev/null

  echo "==> Workload Identity Federation: only $repo on main may deploy"
  exists gcloud iam workload-identity-pools describe github --location global ||
    gcloud iam workload-identity-pools create github --location global --display-name "GitHub Actions"
  exists gcloud iam workload-identity-pools providers describe github --location global --workload-identity-pool github ||
    gcloud iam workload-identity-pools providers create-oidc github --location global \
      --workload-identity-pool github --issuer-uri https://token.actions.githubusercontent.com \
      --attribute-mapping "google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.ref=assertion.ref" \
      --attribute-condition "assertion.repository == '${repo}' && assertion.ref == 'refs/heads/main'"
  gcloud iam service-accounts add-iam-policy-binding "$deployer" --role roles/iam.workloadIdentityUser \
    --member "principalSet://iam.googleapis.com/projects/${number}/locations/global/workloadIdentityPools/github/attribute.repository/${repo}" >/dev/null

  local host="passkey-login-service-${number}.${region}.run.app"
  cat <<VARS

Done. Set these as GitHub repository variables (Settings > Secrets and variables > Actions > Variables):
  GCP_PROJECT_ID     ${PROJECT_ID}
  GCP_REGION         ${region}
  WIF_PROVIDER       projects/${number}/locations/global/workloadIdentityPools/github/providers/github
  DEPLOY_SA          ${deployer}
  RUNTIME_SA         ${runtime}
  CLOUDSQL_INSTANCE  ${PROJECT_ID}:${region}:passkey-db
  RP_ID              ${host}
  RP_ORIGIN          https://${host}
Then push to main (or run the Deploy workflow), and afterwards: ./infra/gcp/setup.sh schedule ${PROJECT_ID} ${region}
VARS
}

schedule() {
  local region=${1:-europe-west3}
  local scheduler="passkey-scheduler@${PROJECT_ID}.iam.gserviceaccount.com"
  gcloud config set project "$PROJECT_ID" >/dev/null
  exists gcloud iam service-accounts describe "$scheduler" ||
    gcloud iam service-accounts create passkey-scheduler --display-name "Passkey job scheduler"
  # May only start this one job.
  gcloud run jobs add-iam-policy-binding passkey-retention --region "$region" \
    --member "serviceAccount:$scheduler" --role roles/run.invoker >/dev/null
  exists gcloud scheduler jobs describe passkey-retention-daily --location "$region" ||
    gcloud scheduler jobs create http passkey-retention-daily --location "$region" \
      --schedule "15 3 * * *" --time-zone UTC --http-method POST \
      --uri "https://run.googleapis.com/v2/projects/${PROJECT_ID}/locations/${region}/jobs/passkey-retention:run" \
      --oauth-service-account-email "$scheduler"
  echo "Daily retention job scheduled at 03:15 UTC."
}

case "$cmd" in
  bootstrap) bootstrap "${@:3}" ;;
  schedule) schedule "${@:3}" ;;
  *) echo "unknown command: $cmd" >&2; exit 2 ;;
esac
