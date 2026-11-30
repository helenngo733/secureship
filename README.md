# Group # — SecureShip: A Security-Gated CI/CD Pipeline
**Members:** _Name 1, Name 2, Name 3_

## What it does
Every `git push` to GitHub triggers a Jenkins pipeline that tests the app, scans the **source code**, the **Python dependencies** and the **Docker image** for vulnerabilities, and then makes one pass/fail decision.

- **Blocked:** the deploy is skipped and a Webex message lists each problem and the version that fixes it.
- **Passed:** the container is deployed, health-checked, and Webex gets a "deployed" message.

No one has to run scanners by hand, read raw reports, or remember to check before deploying.

## Architecture
```
Developer ──git push──► GitHub ──webhook (via ngrok)──► Jenkins
                                                         │
   ┌─────────────────────────────────────────────────────┘
   ▼
 Checkout → Python setup → pytest → Bandit → pip-audit → docker build → Trivy
                                                                          │
                                         security_report.py (Security Gate)
                                           │                         │
                                        FAIL                       PASS
                                           │                         │
                           Webex: 🚨 blocked + findings     docker run + /health check
                                                                     │
                                                      Webex: 🚀 deployed
```

## Technologies
| Tool | Covered in class? | Role |
|---|---|---|
| GitHub + Webhooks | Yes | Source repo; sends push events to Jenkins |
| Jenkins | Yes | Runs the pipeline (`Jenkinsfile`) |
| Docker | Yes | Builds and runs the app image; runs Jenkins itself |
| Python / Flask | Yes | The demo web app |
| pytest (unit tests) | Yes | Tests the app and the gate script |
| Webex API (bot) | Yes | Gets pass/fail notifications |
| **Bandit** | **New** | Static analysis (SAST) of our Python code |
| **pip-audit** | **New** | Checks `requirements.txt` against known-vulnerability databases |
| **Trivy** | **New** | Scans the built Docker image (OS packages + Python libraries) for CVEs |
| ngrok | New | Exposes local Jenkins so GitHub can reach the webhook |

## Repository layout
```
app/app.py                    Flask app (intentionally vulnerable "before" version)
tests/test_app.py             App unit tests
scripts/security_report.py    Security gate + Webex notifier (stdlib only)
scripts/tests/                Gate unit tests + sample scanner reports
requirements.txt              App dependencies (old, vulnerable pins)
requirements-dev.txt          pytest, bandit, pip-audit
Dockerfile                    App image (old, EOL base image)
Jenkinsfile                   Pipeline definition
jenkins/Dockerfile            Jenkins + Python + Docker CLI + pinned Trivy
jenkins/docker-compose.yml    Starts Jenkins
demo/fixed/                   The "after" versions used to show the fix
```

## Setup
**Prerequisites:** Docker Desktop (or Docker Engine), Git, a GitHub account, a Webex account, and ngrok.

1. **Webex bot.** Go to developer.webex.com → My Webex Apps → Create a Bot. Copy the **bot access token**. Create a Webex space, add the bot to it, then get the **room ID** (call `GET https://webexapis.com/v1/rooms` with the bot token, or use the "List Rooms" page in the API reference).
2. **Repo.** Push this folder to a new GitHub repository.
3. **Jenkins.** Run `cd jenkins && docker compose up -d --build`, then open http://localhost:8080. Get the admin password with `docker exec secureship-jenkins cat /var/jenkins_home/secrets/initialAdminPassword` and install the suggested plugins.
4. **Credentials.** Go to Manage Jenkins → Credentials → (global) → Add, and create two credentials of type *Secret text*:
   - ID `webex-bot-token`: the bot token
   - ID `webex-room-id`: the room ID
5. **Pipeline job.** Create a New Item → Pipeline → name it `secureship`.
   - Under Triggers, check **GitHub hook trigger for GITScm polling**.
   - Under Pipeline, set Definition to *Pipeline script from SCM*, SCM to Git, enter the repo URL, set branch `*/main`, and Script Path `Jenkinsfile`.
6. **Webhook.** Run `ngrok http 8080` and copy the https URL. In the GitHub repo, go to Settings → Webhooks → Add webhook:
   - Payload URL: `https://<ngrok-url>/github-webhook/` (the trailing slash is required)
   - Content type: `application/json`
   - Events: *Just the push event*
7. **First build.** Click **Build Now** once. This lets Jenkins register the trigger and download the Trivy database, which takes about a minute. After that, every push builds automatically.

## Usage / demo script
1. **Run 1 ("before"):** Push any change. The gate is **BLOCKED**, and Webex shows the Bandit HIGH findings (shell injection, debug mode), the vulnerable `urllib3`/`requests`, and the Trivy CVEs in the EOL base image. The Deploy stage is skipped.
2. **Show the exploit idea:** `/disk?path=/tmp;cat /etc/passwd` would run the second command in the vulnerable version.
3. **Run 2 ("after"):**
   ```
   cp demo/fixed/app/app.py app/app.py
   cp demo/fixed/tests/test_disk.py tests/
   cp demo/fixed/requirements.txt requirements.txt
   cp demo/fixed/Dockerfile Dockerfile
   git commit -am "Fix: remove shell injection, upgrade deps and base image" && git push
   ```
   The gate **PASSES**, the app deploys to http://localhost:5050/health, and Webex posts 🚀.

## Test the gate locally (no Jenkins needed)
```
pip install pytest
pytest                                         # app + gate tests
mkdir -p /tmp/r && cp scripts/tests/fixtures/{bandit,pip-audit,trivy}.json /tmp/r/
python scripts/security_report.py gate --reports /tmp/r --dry-run
```

## Security notes
- The scanner tools are a supply-chain risk too. Trivy is pinned to v0.69.3 and checksum-verified because Trivy's own release channel was compromised in March 2026 (CVE-2026-33634).
- Secrets live only in Jenkins credentials and are never committed to the repo.
- If a scanner crashes and writes no report, the gate **fails closed**: a missing report is never treated as "clean".
- The Jenkins container runs as root with the Docker socket mounted. That is acceptable for a lab but should not be used in production.
