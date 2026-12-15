
pipeline {
    agent any
    triggers {
    pollSCM('H/2 * * * *')
}

    options {
        timeout(time: 10, unit: 'MINUTES')
        disableConcurrentBuilds()
        skipDefaultCheckout(true)
        buildDiscarder(logRotator(artifactDaysToKeepStr: '7'))
    }

    stages {
        stage('Checkout Repository') {
            steps {
                deleteDir()
                checkout scm 
            }
        }

        stage('Setup Python') {
            steps {
                bat '''
                    "C:\\Users\\nithishkumar.s\\AppData\\Local\\Programs\\Python\\Python312\\python.exe" -m venv .venv
                    .venv\\Scripts\\python.exe -m pip install --upgrade pip
                    .venv\\Scripts\\python.exe -m pip install -r requirements-risk.txt
                '''
            }
        }

        stage('Setup OPA') {
            steps {
                bat '''
                    curl.exe -fL https://github.com/open-policy-agent/opa/releases/download/v1.22.4/opa_windows_amd64.exe -o opa.exe
                '''
            }
        }

        stage('Verify Tools') {
            steps {
                bat '''
                    .venv\\Scripts\\python.exe --version
                    .venv\\Scripts\\checkov.exe --version
                    opa.exe version
                '''
            }
        }

        stage('Validate OPA Policies') {
            steps {
                bat 'opa.exe check policies/security.rego'
            }
        }

        stage('Infrastructure Risk Analysis') {
            steps {
                bat '''
                    set "PATH=%WORKSPACE%\\.venv\\Scripts;%WORKSPACE%;%PATH%"
                    python scripts/risk_engine.py
                '''
            }
        }

        stage('Publish Risk Summary') {
            steps {
                bat '.venv\\Scripts\\python.exe scripts/risk_gate.py --summary-only'
            }
        }

        stage('AI Risk Analysis') {
            steps {
                withCredentials([
                    string(
                        credentialsId: 'GEMINI_API_KEY',
                        variable: 'GEMINI_API_KEY'
                    )
                ]) {
                    bat '.venv\\Scripts\\python.exe scripts/ai_analyzer.py'
                }
            }
        }

        stage('Enforce Infrastructure Risk Gate') {
            steps {
                bat '.venv\\Scripts\\python.exe scripts/risk_gate.py'
            }
        }
    }

    post {
        always {
            archiveArtifacts(
                artifacts: 'reports/*.json',
                allowEmptyArchive: true
            )
        }
    }
}
