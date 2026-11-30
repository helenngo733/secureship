// SecureShip: security-gated CI/CD pipeline
//
// Flow: GitHub push --webhook--> Jenkins
//   1 Checkout      2 Python setup     3 Unit tests (pytest)
//   4 Bandit (code) 5 pip-audit (deps) 6 Docker build
//   7 Trivy (image) 8 Security gate -> Webex   9 Deploy + health check
//
// Scanners never fail the build themselves ("|| true"); they only write JSON.
// The Security Gate stage is the ONE place that decides pass/fail, so every
// scan always runs and the Webex message shows the full picture.

pipeline {
    agent any

    triggers {
        githubPush()   // fired by the GitHub webhook -> /github-webhook/
    }

    options {
        buildDiscarder(logRotator(numToKeepStr: '20'))
        disableConcurrentBuilds()
    }

    environment {
        IMAGE_NAME   = 'secureship'
        IMAGE_TAG    = "${env.BUILD_NUMBER}"
        APP_PORT     = '5050'
        REPORTS      = 'reports'
        TRIVY_CACHE  = '/var/jenkins_home/.cache/trivy'
        // Gate policy (change these live in the demo to show it is configurable)
        FAIL_ON_TRIVY     = 'CRITICAL,HIGH'
        FAIL_ON_BANDIT    = 'HIGH'
        FAIL_ON_PIP_AUDIT = 'true'
    }

    stages {
        stage('Checkout') {
            steps {
                checkout scm
                sh 'rm -rf "$REPORTS" && mkdir -p "$REPORTS"'
            }
        }

        stage('Python Setup') {
            steps {
                sh '''
                    python3 -m venv .venv
                    . .venv/bin/activate
                    pip install --quiet --upgrade pip
                    pip install --quiet -r requirements.txt -r requirements-dev.txt
                '''
            }
        }

        stage('Unit Tests') {
            steps {
                sh '. .venv/bin/activate && pytest -q --junitxml="$REPORTS/junit.xml"'
            }
            post {
                always { junit allowEmptyResults: true, testResults: 'reports/junit.xml' }
            }
        }

        stage('SAST - Bandit') {
            steps {
                // -r app : scan only our application code (not tests/tools)
                sh '. .venv/bin/activate && bandit -r app -f json -o "$REPORTS/bandit.json" || true'
            }
        }

        stage('Dependency Audit - pip-audit') {
            steps {
                // Checks requirements.txt against the PyPI/OSV advisory databases
                sh '. .venv/bin/activate && pip-audit -r requirements.txt -f json -o "$REPORTS/pip-audit.json" || true'
            }
        }

        stage('Build Image') {
            steps {
                sh 'docker build -t "$IMAGE_NAME:$IMAGE_TAG" .'
            }
        }

        stage('Image Scan - Trivy') {
            steps {
                // --ignore-unfixed: only report CVEs that actually have a fix,
                //                   so the gate blocks on things we can act on
                // --scanners vuln  : vulnerability scan only (faster)
                sh '''
                    trivy image \
                      --cache-dir "$TRIVY_CACHE" \
                      --scanners vuln \
                      --ignore-unfixed \
                      --format json \
                      --output "$REPORTS/trivy.json" \
                      "$IMAGE_NAME:$IMAGE_TAG" || true
                '''
            }
        }

        stage('Security Gate') {
            steps {
                script { env.GATE_RAN = 'true' }
                withCredentials([
                    string(credentialsId: 'webex-bot-token', variable: 'WEBEX_BOT_TOKEN'),
                    string(credentialsId: 'webex-room-id',  variable: 'WEBEX_ROOM_ID')
                ]) {
                    // exits 1 on FAIL -> stage red -> Deploy is skipped
                    sh '. .venv/bin/activate && python scripts/security_report.py gate --reports "$REPORTS"'
                }
                script { env.GATE_PASSED = 'true' }
            }
        }

        stage('Deploy') {
            steps {
                sh '''
                    docker rm -f secureship-app 2>/dev/null || true
                    docker run -d --name secureship-app \
                      -p "$APP_PORT:5000" \
                      -e APP_VERSION="$IMAGE_TAG" \
                      "$IMAGE_NAME:$IMAGE_TAG"

                    # health check: retry for up to ~20s
                    for i in $(seq 1 10); do
                      if curl -fsS "http://host.docker.internal:$APP_PORT/health"; then
                        echo; echo "App is healthy"; exit 0
                      fi
                      sleep 2
                    done
                    echo "Health check failed"; docker logs secureship-app; exit 1
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'reports/*.json, reports/*.xml', allowEmptyArchive: true
        }
        success {
            withCredentials([
                string(credentialsId: 'webex-bot-token', variable: 'WEBEX_BOT_TOKEN'),
                string(credentialsId: 'webex-room-id',  variable: 'WEBEX_ROOM_ID')
            ]) {
                sh '''. .venv/bin/activate && python scripts/security_report.py notify --message \
"🚀 **secureship #$BUILD_NUMBER deployed** - passed all security checks. App: http://localhost:$APP_PORT/health"'''
            }
        }
        failure {
            script {
                // The gate already posted its own detailed message when it blocked.
                // Only send a message here for failures it did not cover.
                def msg = null
                if (env.GATE_RAN != 'true') {
                    msg = "❌ **secureship #${env.BUILD_NUMBER} failed before the security gate** (unit tests or build). ${env.BUILD_URL}console"
                } else if (env.GATE_PASSED == 'true') {
                    msg = "⚠️ **secureship #${env.BUILD_NUMBER} passed security but the deploy/health check failed.** ${env.BUILD_URL}console"
                }
                if (msg) {
                    withCredentials([
                        string(credentialsId: 'webex-bot-token', variable: 'WEBEX_BOT_TOKEN'),
                        string(credentialsId: 'webex-room-id',  variable: 'WEBEX_ROOM_ID')
                    ]) {
                        withEnv(["MSG=${msg}"]) {
                            sh 'python3 scripts/security_report.py notify --message "$MSG"'
                        }
                    }
                }
            }
        }
    }
}
