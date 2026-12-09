// =====================================================================
// SecureDev - Pipeline DevSecOps (Jenkins + Docker)
// Etapas: Checkout -> SAST (Bandit + Semgrep) -> SCA (pip-audit + SBOM) -> Build
//         -> Test (unit + seguridad) -> Deploy -> DAST (OWASP ZAP) -> Trazabilidad
// Las etapas de seguridad NO detienen el pipeline: lo marcan UNSTABLE para que
// igual se despliegue en el lab, ZAP pueda escanear y todo quede documentado.
// =====================================================================

def traza(String msg) {
    sh "echo \"- \$(date '+%Y-%m-%d %H:%M:%S') | ${msg}\" >> reports/trazabilidad.md"
}

pipeline {
    agent any

    options {
        timestamps()
        buildDiscarder(logRotator(numToKeepStr: '30'))
        disableConcurrentBuilds()
    }

    // Re-ejecuta el pipeline cada lunes 03:00 aprox. para detectar CVE nuevos en dependencias
    triggers { cron('H 3 * * 1') }

    parameters {
        choice(name: 'ZAP_SCAN', choices: ['baseline', 'full'],
               description: 'baseline = pasivo (rapido). full = activo (encuentra SQLi/XSS, ~5-10 min)')
    }

    environment {
        APP_NAME = 'securedev-app'
        IMAGE    = "securedev-app:${env.BUILD_NUMBER}"
        NET      = 'securedev-net'
        APP_URL  = 'http://securedev-app:5000'
        SEC      = '/opt/sec/bin'
        ZAP_TARGET = 'http://securedev-app:5000/?input=test'   // URL con el parametro vulnerable
        SEMGREP_ENABLE_VERSION_CHECK = '0'
    }

    stages {

        stage('Checkout') {
            steps {
                checkout scm
                sh 'rm -rf reports && mkdir -p reports'
                script {
                    env.COMMIT = sh(returnStdout: true, script: 'git rev-parse --short HEAD').trim()
                    env.AUTHOR = sh(returnStdout: true, script: 'git log -1 --pretty=%an').trim()
                    env.COMMIT_MSG = sh(returnStdout: true, script: 'git log -1 --pretty=%s').trim()
                }
                sh """
                  cat > reports/trazabilidad.md <<EOF
# Registro de trazabilidad - Build #${BUILD_NUMBER}
| Campo | Valor |
|---|---|
| Job | ${env.JOB_NAME} |
| Build | #${BUILD_NUMBER} |
| Commit | ${env.COMMIT} |
| Autor | ${env.AUTHOR} |
| Mensaje | ${env.COMMIT_MSG} |
| Imagen | ${env.IMAGE} |
| Inicio | \$(date '+%Y-%m-%d %H:%M:%S') |

## Bitacora de etapas
EOF
                """
                traza("Checkout OK - commit ${env.COMMIT}")
            }
        }

        stage('SAST - Bandit + Semgrep') {
            steps {
                // Bandit: analisis estatico general de Python
                sh '${SEC}/bandit -r . -x ./tests -f html -o reports/bandit.html || true'
                sh '${SEC}/bandit -r . -x ./tests -f json -o reports/bandit.json || true'
                // Semgrep: regla propia de XSS para Flask (.semgrep/flask-xss.yml)
                sh '${SEC}/semgrep --config .semgrep --metrics=off --quiet --json -o reports/semgrep.json . || true'
                sh '${SEC}/semgrep --config .semgrep --metrics=off --quiet --text -o reports/semgrep.txt . || true'
                script {
                    env.BANDIT_HIGH = sh(returnStdout: true, script: '''python3 -c "import json;r=json.load(open('reports/bandit.json'))['results'];print(sum(1 for i in r if i['issue_severity']=='HIGH'))"''').trim()
                    env.BANDIT_TOTAL = sh(returnStdout: true, script: '''python3 -c "import json;print(len(json.load(open('reports/bandit.json'))['results']))"''').trim()
                    env.SEMGREP = sh(returnStdout: true, script: '''python3 -c "import json;print(len(json.load(open('reports/semgrep.json'))['results']))"''').trim()
                }
                traza("SAST Bandit: ${env.BANDIT_TOTAL} hallazgos (${env.BANDIT_HIGH} altos) | Semgrep XSS: ${env.SEMGREP} hallazgos")
                catchError(buildResult: 'UNSTABLE', stageResult: 'UNSTABLE') {
                    // Quality gate: falla la etapa con hallazgos ALTOS de Bandit o cualquier hallazgo de Semgrep
                    sh '${SEC}/bandit -r . -x ./tests --severity-level high -q'
                    sh '${SEC}/semgrep --config .semgrep --metrics=off --quiet --error .'
                }
            }
        }

        stage('SCA - Dependencias') {
            steps {
                sh '${SEC}/pip-audit -r requirements.txt -f markdown -o reports/pip-audit.md || true'
                sh '${SEC}/pip-audit -r requirements.txt -f json -o reports/pip-audit.json || true'
                sh '${SEC}/pip-audit -r requirements.txt -f cyclonedx-json -o reports/sbom-cyclonedx.json || true'
                script {
                    env.DEP_VULNS = sh(returnStdout: true, script: '''python3 -c "import json;d=json.load(open('reports/pip-audit.json'));print(len({(x['name'],v['id']) for x in d['dependencies'] for v in x.get('vulns',[])}))"''').trim()
                }
                traza("SCA pip-audit: ${env.DEP_VULNS} vulnerabilidades conocidas en dependencias (SBOM generado)")
                catchError(buildResult: 'UNSTABLE', stageResult: 'UNSTABLE') {
                    // Quality gate: cualquier CVE conocido en dependencias marca la etapa
                    sh '${SEC}/pip-audit -r requirements.txt'
                }
            }
        }

        stage('Build') {
            steps {
                sh "docker build -t ${IMAGE} --label git.commit=${env.COMMIT} --label jenkins.build=${BUILD_NUMBER} ."
                sh "docker tag ${IMAGE} ${APP_NAME}:latest"
                traza("Build: imagen ${env.IMAGE} construida")
            }
        }

        stage('Test') {
            steps {
                sh """
                  docker rm -f test-${BUILD_NUMBER} 2>/dev/null || true
                  docker run --name test-${BUILD_NUMBER} \
                    ${IMAGE} python -m pytest -v --junitxml=/tmp/junit.xml || true
                  docker cp test-${BUILD_NUMBER}:/tmp/junit.xml reports/junit.xml
                  docker rm -f test-${BUILD_NUMBER}
                """
                script {
                    def t = junit(testResults: 'reports/junit.xml', allowEmptyResults: false)
                    env.TESTS = "${t.totalCount - t.failCount}/${t.totalCount} OK"
                }
                traza("Tests unitarios + seguridad: ${env.TESTS}")
            }
        }

        stage('Deploy') {
            steps {
                withCredentials([string(credentialsId: 'securedev-admin-password', variable: 'APP_SECRET')]) {
                    sh '''
                      docker rm -f ${APP_NAME} 2>/dev/null || true
                      docker run -d --name ${APP_NAME} --network ${NET} -p 5000:5000 \
                        --restart unless-stopped \
                        -e SECRET_KEY="$APP_SECRET" \
                        ${IMAGE}
                    '''
                }
                sh '''
                  for i in $(seq 1 30); do
                    curl -fs -o /dev/null ${APP_URL}/ && exit 0
                    sleep 2
                  done
                  echo "La app no respondio al health check" && exit 1
                '''
                traza("Deploy: ${env.APP_NAME} desplegado en ${env.APP_URL} (puerto 5000 del host)")
            }
        }

        stage('DAST - OWASP ZAP') {
            steps {
                script {
                    def zapScript = params.ZAP_SCAN == 'full' ? 'zap-full-scan.py' : 'zap-baseline.py'
                    sh """
                      docker rm -f zap-${BUILD_NUMBER} 2>/dev/null || true
                      docker run --name zap-${BUILD_NUMBER} --network ${NET} ghcr.io/zaproxy/zaproxy:stable \
                        bash -c "mkdir -p /zap/wrk && ${zapScript} -t ${ZAP_TARGET} -m 1 -z '-config scanner.maxScanDurationInMins=5 -config scanner.maxRuleDurationInMins=1' -r zap-report.html -J zap-report.json -I" || true
                      docker cp zap-${BUILD_NUMBER}:/zap/wrk/zap-report.html reports/ || true
                      docker cp zap-${BUILD_NUMBER}:/zap/wrk/zap-report.json reports/ || true
                      docker rm -f zap-${BUILD_NUMBER}
                    """
                    env.ZAP_HIGH = sh(returnStdout: true, script: '''python3 -c "
import json
try:
    d=json.load(open('reports/zap-report.json'))
    print(sum(1 for s in d['site'] for a in s['alerts'] if a['riskcode']=='3'))
except Exception: print('N/A')"''').trim()
                    env.ZAP_MED = sh(returnStdout: true, script: '''python3 -c "
import json
try:
    d=json.load(open('reports/zap-report.json'))
    print(sum(1 for s in d['site'] for a in s['alerts'] if a['riskcode']=='2'))
except Exception: print('N/A')"''').trim()
                }
                traza("DAST ZAP (${params.ZAP_SCAN}): ${env.ZAP_HIGH} alertas ALTAS, ${env.ZAP_MED} MEDIAS")
                script {
                    if (env.ZAP_HIGH != '0' && env.ZAP_HIGH != 'N/A') {
                        unstable("ZAP encontro ${env.ZAP_HIGH} alertas de riesgo ALTO")
                    }
                }
            }
        }
    }

    post {
        always {
            script {
                sh """
                  cat >> reports/trazabilidad.md <<EOF

## Resumen de seguridad
| Control | Resultado |
|---|---|
| SAST Bandit (total / altas) | ${env.BANDIT_TOTAL ?: '-'} / ${env.BANDIT_HIGH ?: '-'} |
| SAST Semgrep (XSS) | ${env.SEMGREP ?: '-'} |
| SCA pip-audit (CVE en dependencias) | ${env.DEP_VULNS ?: '-'} |
| Tests (unit + seguridad) | ${env.TESTS ?: '-'} |
| DAST ZAP (altas / medias) | ${env.ZAP_HIGH ?: '-'} / ${env.ZAP_MED ?: '-'} |
| Resultado final | ${currentBuild.currentResult} |
| Fin | \$(date '+%Y-%m-%d %H:%M:%S') |
EOF
                  # Registro historico acumulado de todos los builds (auditoria)
                  mkdir -p /var/jenkins_home/auditoria
                  F=/var/jenkins_home/auditoria/securedev-auditoria.csv
                  [ -f \$F ] || echo "fecha;build;commit;autor;bandit_altas;semgrep_xss;cve_dependencias;tests;zap_altas;resultado" > \$F
                  echo "\$(date '+%Y-%m-%d %H:%M:%S');${BUILD_NUMBER};${env.COMMIT};${env.AUTHOR};${env.BANDIT_HIGH};${env.SEMGREP};${env.DEP_VULNS};${env.TESTS};${env.ZAP_HIGH};${currentBuild.currentResult}" >> \$F
                  cp \$F reports/historial-auditoria.csv
                """
            }
            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true, fingerprint: true
            publishHTML(target: [reportDir: 'reports', reportFiles: 'zap-report.html',
                                 reportName: 'Reporte OWASP ZAP', keepAll: true, alwaysLinkToLastBuild: true, allowMissing: true])
            publishHTML(target: [reportDir: 'reports', reportFiles: 'semgrep.txt',
                                 reportName: 'Reporte Semgrep (XSS)', keepAll: true, alwaysLinkToLastBuild: true, allowMissing: true])
            publishHTML(target: [reportDir: 'reports', reportFiles: 'bandit.html',
                                 reportName: 'Reporte Bandit (SAST)', keepAll: true, alwaysLinkToLastBuild: true, allowMissing: true])
        }
    }
}
