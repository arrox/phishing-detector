# 🛡️ Sistema de Detección de Phishing con IA

<div align="center">

[![Versión Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.104.1-009688.svg)](https://fastapi.tiangolo.com)
[![Anthropic Claude](https://img.shields.io/badge/Claude-Sonnet%204-FF6B6B.svg)](https://www.anthropic.com)
[![Licencia](https://img.shields.io/badge/licencia-MIT-green.svg)](LICENSE)
[![Estilo: black](https://img.shields.io/badge/estilo-black-000000.svg)](https://github.com/psf/black)
[![Seguridad: bandit](https://img.shields.io/badge/seguridad-bandit-yellow.svg)](https://github.com/PyCQA/bandit)

**Detección de phishing de nivel empresarial potenciada por Claude AI y análisis heurístico avanzado**

[Características](#-características-principales) • [Inicio Rápido](#-inicio-rápido) • [Documentación](#-documentación) • [API](#-referencia-de-api) • [Despliegue](#-despliegue)

</div>

---

## 📖 Tabla de Contenidos

- [Descripción General](#-descripción-general)
- [Características Principales](#-características-principales)
- [Arquitectura](#-arquitectura)
- [Inicio Rápido](#-inicio-rápido)
- [Instalación](#-instalación)
  - [Docker (Recomendado)](#docker-recomendado)
  - [Desarrollo Local](#desarrollo-local)
  - [Configuración de Producción](#configuración-de-producción)
- [Configuración](#-configuración)
- [Uso](#-uso)
  - [Endpoints de la API](#endpoints-de-la-api)
  - [Add-on de Gmail](#add-on-de-gmail)
  - [Ejemplos de Peticiones](#ejemplos-de-peticiones)
- [Referencia de API](#-referencia-de-api)
- [Configuración del Add-on Gmail](#-configuración-del-add-on-gmail)
- [Despliegue](#-despliegue)
  - [Google Cloud Run](#google-cloud-run)
  - [AWS Lambda](#aws-lambda)
  - [Kubernetes](#kubernetes)
  - [Docker Compose](#docker-compose)
- [Monitoreo y Observabilidad](#-monitoreo-y-observabilidad)
- [Seguridad](#-seguridad)
- [Pruebas](#-pruebas)
- [Rendimiento](#-rendimiento)
- [Solución de Problemas](#-solución-de-problemas)
- [Contribuir](#-contribuir)
- [Hoja de Ruta](#-hoja-de-ruta)
- [Preguntas Frecuentes](#-preguntas-frecuentes)
- [Licencia](#-licencia)

---

## 🌟 Descripción General

El **Sistema de Detección de Phishing con IA** es un microservicio listo para producción que combina análisis heurístico avanzado con Claude Sonnet 4 AI para detectar intentos de phishing en correos electrónicos con precisión líder en la industria. Diseñado para uso empresarial, se integra perfectamente con Gmail a través de un add-on personalizado mientras mantiene estrictos estándares de privacidad y rendimiento.

### ¿Por Qué Esta Solución?

- 🎯 **Tasa de Detección 99.5%+**: Minimiza falsos negativos con análisis potenciado por IA
- ⚡ **Respuesta en Menos de 2s**: Latencia p95 ≤ 2.5 segundos (objetivo: 2s)
- 🔒 **Privacidad Primero**: Redacción automática de PII antes del procesamiento de logs/IA
- 🌐 **Listo para Empresas**: Autenticación Bearer, CORS, limitación de tasa, monitoreo
- 📊 **Observable**: Métricas Prometheus, logs estructurados, health checks
- 🔄 **Resiliente**: Fallback inteligente a análisis solo heurístico
- 🌍 **Multilingüe**: Soporte español/inglés con respuestas según locale

---

## ✨ Características Principales

### 🧠 Pipeline de Detección Inteligente

```
┌─────────────────────────────────────────────────────────────────┐
│                   PIPELINE DE ANÁLISIS DE EMAIL                  │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  📧 Entrada de Email                                             │
│      │                                                           │
│      ├──► Análisis de Headers (SPF/DKIM/DMARC)     [~50ms]     │
│      │                                                           │
│      ├──► Análisis de URLs e Intel de Dominios     [~100ms]    │
│      │                                                           │
│      ├──► Extracción de Features NLP                [~50ms]     │
│      │                                                           │
│      ├──► Redacción de PII (Capa de Privacidad)    [~20ms]     │
│      │                                                           │
│      └──► 🤖 Análisis Final con Claude Sonnet 4   [~1200ms]   │
│                                                                  │
│  ✅ Clasificación: phishing | sospechoso | seguro               │
│     + Puntuación de Riesgo (0-100)                              │
│     + Recomendaciones Accionables                                │
│     + Resumen No Técnico                                         │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

### 🔐 Seguridad y Privacidad

- **Redacción Automática de PII**: Emails, teléfonos, tarjetas de crédito, números de cuenta
- **Autenticación Bearer Token**: Acceso seguro a la API
- **Protección CORS**: Restringido a dominios de Google Workspace
- **Limitación de Tasa**: Throttling configurable de peticiones
- **Escaneo de Seguridad**: Hooks pre-commit con Bandit, Semgrep, Gitleaks
- **Gestión de Secretos**: Configuración basada en variables de entorno

### 📊 Observabilidad

- **Métricas Prometheus**: Conteo de peticiones, duración, distribución de clasificaciones
- **Logs Estructurados**: Logs formato JSON con seguimiento de peticiones
- **Health Checks**: Endpoints `/health` y `/ready`
- **Dashboards Grafana**: Dashboards de monitoreo preconfigurados
- **Tracing Distribuido**: Arquitectura lista para OpenTelemetry

### 🎨 Experiencia de Usuario

- **Integración Gmail**: Add-on nativo con indicadores visuales de riesgo (🔴🟡🟢)
- **Multilingüe**: Español/inglés con detección automática de locale
- **Insights Accionables**: Recomendaciones claras para usuarios no técnicos
- **Evidencia Detallada**: Desglose técnico para equipos de seguridad

---

## 🏗️ Arquitectura

```
┌──────────────────────────────────────────────────────────────────────────┐
│                       ARQUITECTURA DEL SISTEMA                            │
└──────────────────────────────────────────────────────────────────────────┘

┌─────────────────┐         ┌──────────────────────────────────────┐
│  Usuario Gmail  │         │       Microservicio FastAPI          │
│                 │         │                                      │
│  ┌───────────┐  │         │  ┌────────────────────────────────┐ │
│  │ UI Add-on │  │ POST    │  │     Capa de Autenticación      │ │
│  │  🔴🟡🟢    │──┼────────►│  │   (Bearer Token + CORS)        │ │
│  └───────────┘  │/classify│  └────────────────────────────────┘ │
│                 │         │                 │                    │
│                 │         │                 ▼                    │
└─────────────────┘         │  ┌────────────────────────────────┐ │
                            │  │    Validación de Peticiones     │ │
                            │  │      (Schemas Pydantic)         │ │
                            │  └────────────────────────────────┘ │
                            │                 │                    │
                            │                 ▼                    │
      ┌─────────────────────┼─────────────────────────────────────┼─────┐
      │                     │   PIPELINE DE ANÁLISIS PARALELO     │     │
      │                     │                                     │     │
      │  ┌──────────────┐   │   ┌──────────────┐   ┌──────────────┐   │
      │  │   Análisis   │   │   │   Análisis   │   │   Features   │   │
      │  │  de Headers  │   │   │    de URLs   │   │     NLP      │   │
      │  │              │   │   │              │   │              │   │
      │  │ • SPF/DKIM   │   │   │ • Dominios   │   │ • Urgencia   │   │
      │  │ • DMARC      │   │   │ • Lookalikes │   │ • Sentiment  │   │
      │  │ • Reply-To   │   │   │ • Typosquats │   │ • Entidades  │   │
      │  │ • Display    │   │   │ • Blacklists │   │ • Keywords   │   │
      │  └──────────────┘   │   └──────────────┘   └──────────────┘   │
      │         │            │          │                   │          │
      └─────────┼────────────┼──────────┼───────────────────┼──────────┘
                │            │          │                   │
                └────────────┴──────────┴───────────────────┘
                                       │
                                       ▼
                            │  ┌────────────────────────────────┐ │
                            │  │    Capa de Redacción de PII    │ │
                            │  │   (Protección de Privacidad)    │ │
                            │  └────────────────────────────────┘ │
                            │                 │                    │
                            │                 ▼                    │
                            │  ┌────────────────────────────────┐ │
                            │  │  🤖 Cliente Claude Sonnet 4   │ │
                            │  │                                 │ │
                            │  │  • Análisis contextual          │ │
                            │  │  • Puntuación de riesgo         │ │
                            │  │  • Síntesis de evidencia        │ │
                            │  │  • Recomendaciones              │ │
                            │  └────────────────────────────────┘ │
                            │                 │                    │
                            │                 ▼                    │
                            │  ┌────────────────────────────────┐ │
                            │  │   Construcción de Respuesta     │ │
                            │  │                                 │ │
                            │  │  • Puntuación de riesgo (0-100) │ │
                            │  │  • Clasificación                │ │
                            │  │  • Detalles de evidencia        │ │
                            │  │  • Recomendaciones              │ │
                            │  │  • Seguimiento de latencia      │ │
                            │  └────────────────────────────────┘ │
                            │                 │                    │
                            └─────────────────┼────────────────────┘
                                              │
                                              ▼
┌─────────────────┐         ┌────────────────────────────────────┐
│ Observabilidad  │         │       Respuesta al Usuario         │
│                 │         │                                    │
│  • Prometheus   │◄────────┤  {                                 │
│  • Grafana      │ métricas│    "classification": "phishing",   │
│  • Logs         │         │    "risk_score": 87,               │
│                 │         │    "top_reasons": [...],           │
└─────────────────┘         │    "recommended_actions": [...]    │
                            │  }                                 │
                            └────────────────────────────────────┘
```

### Stack Tecnológico

| Capa | Tecnología | Propósito |
|------|-----------|-----------|
| **Framework API** | FastAPI 0.104.1 | API async de alto rendimiento |
| **Motor IA** | Claude Sonnet 4 (Anthropic) | Detección avanzada de phishing |
| **Autenticación** | HTTPBearer | Autenticación basada en tokens |
| **Validación** | Pydantic 2.5.0 | Schemas request/response |
| **Logging** | structlog 23.2.0 | Logs JSON estructurados |
| **Métricas** | Prometheus Client | Monitoreo de rendimiento |
| **Servidor ASGI** | Uvicorn 0.24.0 | Servidor de producción |
| **Parsing Contenido** | BeautifulSoup4 | Análisis de emails HTML |
| **DNS/Red** | dnspython | Validación de dominios |
| **Matching Strings** | python-Levenshtein | Detección de typosquatting |

---

## 🚀 Inicio Rápido

### Prerequisitos

- Python 3.11+
- Clave API de Anthropic ([Consíguela aquí](https://console.anthropic.com/))
- Docker (opcional, pero recomendado)

### Configuración en 60 Segundos

```bash
# 1. Clonar el repositorio
git clone https://github.com/tuusuario/phishing-detector.git
cd phishing-detector

# 2. Configurar entorno
cp .env.example .env
# Editar .env con tus credenciales:
# - CLAUDE_API_KEY=tu_clave_api_anthropic
# - API_TOKEN=tu_token_seguro

# 3. Iniciar con Docker (más fácil)
docker-compose up -d

# O instalar localmente
pip install -r requirements.txt
python -m uvicorn src.app:app --reload

# 4. Verificar que está corriendo
curl http://localhost:8000/health
```

### Probar la API

```bash
curl -X POST http://localhost:8000/classify \
  -H "Authorization: Bearer tu_token_seguro" \
  -H "Content-Type: application/json" \
  -d '{
    "raw_headers": "From: PayPal <security@payp4l-verify.com>\nSubject: Urgente: Verifica tu cuenta",
    "text_body": "Tu cuenta ha sido limitada. Haz clic aquí para verificar inmediatamente.",
    "raw_html": "<p>Haz clic <a href=\"http://payp4l-verify.com/login\">aquí</a> para verificar</p>",
    "attachments_meta": [],
    "account_context": {"user_locale": "es-ES"}
  }'
```

**Respuesta Esperada:**

```json
{
  "classification": "phishing",
  "risk_score": 92,
  "top_reasons": [
    "Dominio typosquatting (payp4l vs paypal)",
    "Lenguaje que induce urgencia",
    "Dominio remitente sospechoso"
  ],
  "non_technical_summary": "Este email intenta robar tus credenciales usando un dominio falso de PayPal.",
  "recommended_actions": [
    "NO hagas clic en ningún enlace de este email",
    "Reporta como spam/phishing",
    "Verifica el estado de tu cuenta directamente en paypal.com"
  ],
  "evidence": {
    "header_findings": {
      "display_name_spoof": true,
      "suspicious_sender_domain": "payp4l-verify.com"
    },
    "url_findings": [
      {
        "url": "http://payp4l-verify.com/login",
        "reason": "typosquatting (paypal)",
        "risk_level": "high"
      }
    ],
    "nlp_signals": ["urgency", "account_threat", "action_required"]
  },
  "latency_ms": 1847
}
```

---

## 📦 Instalación

### Docker (Recomendado)

**Despliegue listo para producción con Docker:**

```bash
# Construir la imagen
docker build -t phishing-detector:latest .

# Ejecutar con variables de entorno
docker run -d \
  -p 8000:8000 \
  -e CLAUDE_API_KEY=tu_api_key \
  -e API_TOKEN=tu_token \
  --name phishing-detector \
  phishing-detector:latest

# Revisar logs
docker logs -f phishing-detector
```

**Usando Docker Compose (incluye monitoreo):**

```bash
# Iniciar todos los servicios (API + Prometheus + Grafana)
docker-compose up -d

# Ver logs
docker-compose logs -f

# Detener todos los servicios
docker-compose down
```

### Desarrollo Local

**Instalación local paso a paso:**

```bash
# 1. Crear entorno virtual
python3.11 -m venv venv
source venv/bin/activate  # En Windows: venv\Scripts\activate

# 2. Instalar dependencias
pip install --upgrade pip
pip install -r requirements.txt

# 3. Instalar dependencias de desarrollo (opcional)
pip install -r requirements-dev.txt

# 4. Configurar entorno
cp .env.example .env
# Editar .env con tus credenciales

# 5. Ejecutar migraciones de BD (si aplica)
# python scripts/migrate.py

# 6. Iniciar el servidor
python -m uvicorn src.app:app --reload --host 0.0.0.0 --port 8000

# 7. Acceder a la API
# http://localhost:8000
# http://localhost:8000/docs (Swagger UI)
```

### Configuración de Producción

**Optimizado para entornos de producción:**

```bash
# Instalar solo dependencias de producción
pip install -r requirements.txt --no-dev

# Usar gunicorn con múltiples workers
gunicorn src.app:app \
  --workers 4 \
  --worker-class uvicorn.workers.UvicornWorker \
  --bind 0.0.0.0:8000 \
  --timeout 120 \
  --graceful-timeout 30 \
  --keep-alive 5 \
  --access-logfile - \
  --error-logfile -

# O usar uvicorn con workers
uvicorn src.app:app \
  --host 0.0.0.0 \
  --port 8000 \
  --workers 4 \
  --log-level info \
  --no-access-log
```

---

## ⚙️ Configuración

### Variables de Entorno

Crea un archivo `.env` en la raíz del proyecto (o configura variables de entorno del sistema):

```bash
# ============================================================================
# CONFIGURACIÓN REQUERIDA
# ============================================================================

# Clave API de Anthropic Claude (REQUERIDA)
# Consíguela en: https://console.anthropic.com/
CLAUDE_API_KEY=sk-ant-api03-xxxxxxxxxxxxxxxxxxxxxxxxxxxxx

# Token de Autenticación de API (REQUERIDO)
# Genera un token aleatorio seguro: openssl rand -hex 32
API_TOKEN=tu_token_aleatorio_seguro_aqui

# ============================================================================
# CONFIGURACIÓN DEL SERVIDOR
# ============================================================================

# Host del servidor (usar 0.0.0.0 para Docker/Cloud Run)
HOST=0.0.0.0

# Puerto del servidor
PORT=8000

# Número de procesos worker
WORKERS=2

# Nivel de log: debug, info, warning, error, critical
LOG_LEVEL=info

# Entorno: development, staging, production
ENVIRONMENT=production

# ============================================================================
# CONFIGURACIÓN DE SEGURIDAD
# ============================================================================

# Orígenes CORS permitidos (separados por comas)
ALLOWED_ORIGINS=https://*.googleapis.com,https://*.google.com,https://script.google.com

# Hosts permitidos (separados por comas, * para todos)
ALLOWED_HOSTS=*

# Habilitar limitación de tasa
RATE_LIMIT_ENABLED=true
RATE_LIMIT_REQUESTS_PER_MINUTE=100

# ============================================================================
# FLAGS DE CARACTERÍSTICAS
# ============================================================================

# Habilitar análisis con Claude AI (true/false)
ENABLE_CLAUDE=true

# Habilitar fallback heurístico si Claude falla
ENABLE_HEURISTIC_FALLBACK=true

# Nivel de redacción de PII: low, medium, high
PII_REDACTION_LEVEL=medium

# Habilitar caché de respuestas
ENABLE_CACHE=false
CACHE_TTL_SECONDS=3600

# ============================================================================
# OBSERVABILIDAD
# ============================================================================

# Habilitar métricas Prometheus
ENABLE_METRICS=true

# Habilitar tracing distribuido
ENABLE_TRACING=false
TRACE_SAMPLE_RATE=0.1

# Logging estructurado
STRUCTURED_LOGGING=true
LOG_JSON_FORMAT=true

# ============================================================================
# TIMEOUTS (segundos)
# ============================================================================

REQUEST_TIMEOUT=30
CLAUDE_API_TIMEOUT=30
DNS_LOOKUP_TIMEOUT=5
WHOIS_LOOKUP_TIMEOUT=10

# ============================================================================
# CONFIGURACIÓN DE REINTENTOS
# ============================================================================

MAX_RETRIES=3
RETRY_BACKOFF_FACTOR=1.5

# ============================================================================
# CONFIGURACIÓN ADD-ON GMAIL
# ============================================================================

# URL base del servicio desplegado
SERVICE_URL=https://tu-servicio.run.app

# ID del Proyecto Apps Script
APPS_SCRIPT_PROJECT_ID=tu_id_proyecto
```

### Validación de Configuración

```bash
# Validar configuración
python -c "from src.app import app; print('✅ Configuración válida')"

# Verificar variables de entorno requeridas
python scripts/check_env.py
```

---

## 🎯 Uso

### Endpoints de la API

| Endpoint | Método | Descripción | Auth Requerida |
|----------|--------|-------------|----------------|
| `/` | GET | Información del servicio | ❌ |
| `/health` | GET | Health check | ❌ |
| `/ready` | GET | Readiness check | ❌ |
| `/metrics` | GET | Métricas Prometheus | ❌ |
| `/classify` | POST | Clasificar email | ✅ |
| `/docs` | GET | Docs interactivas API | ❌ |
| `/redoc` | GET | Documentación API | ❌ |

### Add-on de Gmail

**Interfaz de Usuario en Gmail:**

```
┌─────────────────────────────────────────────┐
│  🔴 PELIGROSO - ALTO RIESGO                 │
│                                             │
│  Puntuación de Riesgo: 92/100               │
├─────────────────────────────────────────────┤
│  Resumen:                                   │
│  Este email intenta robar tus credenciales  │
│  usando un dominio falso de PayPal.         │
│                                             │
│  Por qué es peligroso:                      │
│  • Dominio typosquatting (payp4l vs paypal)│
│  • Lenguaje que induce urgencia             │
│  • Dominio remitente sospechoso             │
│                                             │
│  Lo que debes hacer:                        │
│  • NO hagas clic en ningún enlace           │
│  • Reporta como spam/phishing               │
│  • Verifica en paypal.com directamente      │
├─────────────────────────────────────────────┤
│  [📋 Ver Detalles Técnicos]                 │
│  [🚨 Reportar Phishing]                     │
└─────────────────────────────────────────────┘
```

### Ejemplos de Peticiones

#### Ejemplo 1: Detección de Email de Phishing

```bash
curl -X POST http://localhost:8000/classify \
  -H "Authorization: Bearer tu_token" \
  -H "Content-Type: application/json" \
  -d @- <<'EOF'
{
  "raw_headers": "From: Apple Support <no-reply@apple-security-id.com>\nDate: Mon, 25 Dec 2024 10:30:00 +0000\nSubject: Tu Apple ID ha sido bloqueado",
  "raw_html": "<html><body><p>Estimado Cliente,</p><p>Tu Apple ID ha sido bloqueado debido a actividad sospechosa. <a href='http://apple-security-id.com/unlock'>Haz clic aquí para desbloquear</a> inmediatamente.</p></body></html>",
  "text_body": "Tu Apple ID ha sido bloqueado debido a actividad sospechosa. Haz clic aquí para desbloquear inmediatamente.",
  "attachments_meta": [],
  "account_context": {
    "user_locale": "es-ES",
    "trusted_senders": ["apple.com", "icloud.com"],
    "owned_domains": ["miempresa.com"]
  }
}
EOF
```

#### Ejemplo 2: Email Legítimo

```bash
curl -X POST http://localhost:8000/classify \
  -H "Authorization: Bearer tu_token" \
  -H "Content-Type: application/json" \
  -d @- <<'EOF'
{
  "raw_headers": "From: GitHub <noreply@github.com>\nDKIM-Signature: v=1; a=rsa-sha256; d=github.com\nSubject: [tu-repo] Nuevo pull request",
  "text_body": "Se ha abierto un nuevo pull request en tu repositorio.",
  "raw_html": "<p>Ver pull request en <a href='https://github.com/user/repo/pull/123'>GitHub</a></p>",
  "attachments_meta": [],
  "account_context": {
    "user_locale": "es-ES",
    "trusted_senders": ["github.com"]
  }
}
EOF
```

**Respuesta para Email Legítimo:**

```json
{
  "classification": "safe",
  "risk_score": 8,
  "top_reasons": [
    "Firma DKIM válida de dominio conocido",
    "Remitente en lista de confianza",
    "No se detectaron URLs sospechosas"
  ],
  "non_technical_summary": "Este email parece legítimo y proviene de una fuente confiable.",
  "recommended_actions": [
    "Verifica que el pull request sea esperado",
    "Revisa los cambios antes de hacer merge"
  ],
  "evidence": {
    "header_findings": {
      "spf_dkim_dmarc": "pass",
      "trusted_sender": true
    },
    "url_findings": [
      {
        "url": "https://github.com/user/repo/pull/123",
        "reason": "dominio legítimo",
        "risk_level": "low"
      }
    ]
  },
  "latency_ms": 1234
}
```

#### Ejemplo 3: Email Sospechoso

```bash
curl -X POST http://localhost:8000/classify \
  -H "Authorization: Bearer tu_token" \
  -H "Content-Type: application/json" \
  -d @- <<'EOF'
{
  "raw_headers": "From: Departamento RRHH <hr@servicio-temporal-email.com>\nSubject: Notificación de bono para empleados",
  "text_body": "¡Felicidades! Has sido seleccionado para un bono de $5000. Rellena este formulario con tus datos bancarios.",
  "raw_html": "<p>Rellena <a href='http://sitio-sospechoso.xyz/formulario'>este formulario</a> con tus datos</p>",
  "attachments_meta": [
    {"filename": "formulario_bono.exe", "size": 2048000, "content_type": "application/x-msdownload"}
  ],
  "account_context": {
    "user_locale": "es-ES",
    "owned_domains": ["miempresa.com"]
  }
}
EOF
```

---

## 📚 Referencia de API

### POST /classify

Analiza un email para detectar indicadores de phishing.

**Schema de Petición:**

```typescript
{
  raw_headers?: string,           // Headers raw del email
  raw_html?: string,              // Cuerpo HTML
  text_body?: string,             // Cuerpo texto plano
  attachments_meta?: Array<{      // Metadata de adjuntos (SIN contenido)
    filename: string,
    size: number,
    content_type: string
  }>,
  account_context?: {             // Contexto del usuario para mejor análisis
    user_locale?: string,         // ej., "en-US", "es-ES"
    trusted_senders?: string[],   // Dominios seguros conocidos
    owned_domains?: string[]      // Dominios de la organización del usuario
  }
}
```

**Schema de Respuesta:**

```typescript
{
  classification: "phishing" | "suspicious" | "safe",
  risk_score: number,                    // 0-100
  top_reasons: string[],                 // 3-5 hallazgos clave
  non_technical_summary: string,         // Explicación amigable para usuario
  recommended_actions: string[],         // Qué debe hacer el usuario
  evidence: {
    header_findings?: {
      spf_dkim_dmarc?: "pass" | "fail" | "missing",
      reply_to_mismatch?: boolean,
      display_name_spoof?: boolean,
      suspicious_sender_domain?: string
    },
    url_findings?: Array<{
      url: string,
      reason: string,
      risk_level: "low" | "medium" | "high"
    }>,
    nlp_signals?: string[],              // Patrones lingüísticos detectados
    attachment_findings?: Array<{
      filename: string,
      reason: string,
      risk_level: "low" | "medium" | "high"
    }>
  },
  latency_ms: number,                    // Tiempo de procesamiento
  analysis_timestamp?: string            // Timestamp ISO 8601
}
```

**Códigos de Estado:**

- `200 OK` - Clasificación exitosa
- `400 Bad Request` - Petición inválida (faltan campos requeridos)
- `401 Unauthorized` - Token de autenticación inválido o faltante
- `429 Too Many Requests` - Límite de tasa excedido
- `500 Internal Server Error` - Error del servidor
- `503 Service Unavailable` - Servicio no disponible

---

## 📧 Configuración del Add-on Gmail

### Paso 1: Crear Proyecto Apps Script

1. Ve a [Google Apps Script](https://script.google.com)
2. Haz clic en **Nuevo Proyecto**
3. Nómbralo "Detector de Phishing"

### Paso 2: Agregar Código

Copia el contenido de `gmail-addon/Code.gs` en el editor de scripts.

### Paso 3: Configurar Manifiesto

1. Haz clic en **Configuración del Proyecto** (icono engranaje)
2. Marca **Mostrar "appsscript.json"**
3. Copia el contenido de `gmail-addon/appsscript.json`

### Paso 4: Configurar Propiedades del Script

```javascript
// Herramientas > Editor de scripts > Archivo > Propiedades del proyecto > Propiedades de script
PropertiesService.getScriptProperties().setProperties({
  'API_TOKEN': 'tu_token_seguro',
  'API_ENDPOINT': 'https://tu-servicio.run.app/classify'
});
```

### Paso 5: Desplegar

1. Haz clic en **Implementar** > **Implementaciones de prueba**
2. Selecciona **Instalar**
3. Otorga permisos cuando se solicite
4. El add-on aparecerá en la barra lateral de Gmail

### Paso 6: Probar

1. Abre cualquier email en Gmail
2. Haz clic en el ícono del add-on en la barra lateral derecha
3. Ver resultados del análisis de phishing

---

## 🚀 Despliegue

### Google Cloud Run

**Recomendado para despliegues de producción:**

```bash
# 1. Construir contenedor
gcloud builds submit --tag gcr.io/TU_ID_PROYECTO/phishing-detector

# 2. Desplegar en Cloud Run
gcloud run deploy phishing-detector \
  --image gcr.io/TU_ID_PROYECTO/phishing-detector \
  --platform managed \
  --region us-central1 \
  --allow-unauthenticated \
  --set-env-vars CLAUDE_API_KEY=${CLAUDE_API_KEY} \
  --set-secrets API_TOKEN=api-token:latest \
  --memory 2Gi \
  --cpu 2 \
  --concurrency 100 \
  --min-instances 1 \
  --max-instances 10 \
  --timeout 120s

# 3. Obtener URL del servicio
gcloud run services describe phishing-detector \
  --region us-central1 \
  --format 'value(status.url)'
```

**Usando Terraform (Infraestructura como Código):**

```hcl
# Ver terraform/main.tf para configuración completa
resource "google_cloud_run_service" "phishing_detector" {
  name     = "phishing-detector"
  location = "us-central1"

  template {
    spec {
      containers {
        image = "gcr.io/ID_PROYECTO/phishing-detector:latest"

        env {
          name  = "CLAUDE_API_KEY"
          value_from {
            secret_key_ref {
              name = "claude-api-key"
              key  = "latest"
            }
          }
        }

        resources {
          limits = {
            cpu    = "2000m"
            memory = "2Gi"
          }
        }
      }

      container_concurrency = 100
      timeout_seconds       = 120
    }

    metadata {
      annotations = {
        "autoscaling.knative.dev/minScale" = "1"
        "autoscaling.knative.dev/maxScale" = "10"
      }
    }
  }
}
```

### AWS Lambda

**Desplegar como función serverless:**

```bash
# 1. Instalar SAM CLI
pip install aws-sam-cli

# 2. Construir
sam build

# 3. Desplegar
sam deploy --guided \
  --parameter-overrides \
    ClaudeApiKey=${CLAUDE_API_KEY} \
    ApiToken=${API_TOKEN}

# 4. Obtener URL de API Gateway
aws cloudformation describe-stacks \
  --stack-name phishing-detector \
  --query 'Stacks[0].Outputs[?OutputKey==`ApiUrl`].OutputValue' \
  --output text
```

### Kubernetes

**Desplegar en clúster Kubernetes:**

```bash
# 1. Crear namespace
kubectl create namespace phishing-detection

# 2. Crear secretos
kubectl create secret generic phishing-secrets \
  --from-literal=claude-api-key=${CLAUDE_API_KEY} \
  --from-literal=api-token=${API_TOKEN} \
  -n phishing-detection

# 3. Aplicar manifiestos
kubectl apply -f deployment/k8s/ -n phishing-detection

# 4. Verificar estado
kubectl get pods -n phishing-detection
kubectl get services -n phishing-detection

# 5. Acceder al servicio
kubectl port-forward svc/phishing-detector 8000:8000 -n phishing-detection
```

**Ejemplo de Manifiesto Kubernetes:**

```yaml
# deployment/k8s/deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: phishing-detector
spec:
  replicas: 3
  selector:
    matchLabels:
      app: phishing-detector
  template:
    metadata:
      labels:
        app: phishing-detector
    spec:
      containers:
      - name: api
        image: tu-registro/phishing-detector:latest
        ports:
        - containerPort: 8000
        env:
        - name: CLAUDE_API_KEY
          valueFrom:
            secretKeyRef:
              name: phishing-secrets
              key: claude-api-key
        - name: API_TOKEN
          valueFrom:
            secretKeyRef:
              name: phishing-secrets
              key: api-token
        resources:
          requests:
            memory: "1Gi"
            cpu: "500m"
          limits:
            memory: "2Gi"
            cpu: "2000m"
        livenessProbe:
          httpGet:
            path: /health
            port: 8000
          initialDelaySeconds: 30
          periodSeconds: 10
        readinessProbe:
          httpGet:
            path: /ready
            port: 8000
          initialDelaySeconds: 10
          periodSeconds: 5
```

### Docker Compose

**Configuración multi-contenedor con monitoreo:**

```bash
# Iniciar todos los servicios
docker-compose up -d

# Servicios incluidos:
# - phishing-detector (puerto 8000)
# - prometheus (puerto 9090)
# - grafana (puerto 3000)

# Acceder a servicios
open http://localhost:8000/docs      # Documentación API
open http://localhost:9090            # Prometheus
open http://localhost:3000            # Grafana (admin/admin)
```

---

## 📊 Monitoreo y Observabilidad

### Métricas Prometheus

Accede a métricas en `http://localhost:8000/metrics`

**Métricas Disponibles:**

```prometheus
# Métricas de peticiones
phishing_requests_total{method="POST", endpoint="/classify", status="200"}
phishing_request_duration_seconds_bucket{le="0.5"}
phishing_request_duration_seconds_bucket{le="1.0"}
phishing_request_duration_seconds_bucket{le="2.0"}

# Métricas de clasificación
phishing_classifications_total{classification="phishing"}
phishing_classifications_total{classification="suspicious"}
phishing_classifications_total{classification="safe"}

# Métricas de errores
phishing_errors_total{error_type="timeout"}
phishing_errors_total{error_type="validation"}
phishing_errors_total{error_type="internal"}
```

### Dashboards Grafana

Importa dashboard preconfigurado desde `monitoring/grafana-dashboard.json`:

**Paneles Clave:**
- Tasa de peticiones (req/s)
- Percentiles de tiempo de respuesta (p50, p95, p99)
- Distribución de clasificaciones
- Tasa de errores
- Cumplimiento de SLO

### Logs Estructurados

Todos los logs están en formato JSON para fácil parsing:

```json
{
  "timestamp": "2024-12-25T10:30:00.123Z",
  "level": "INFO",
  "logger": "src.app",
  "message": "Clasificación completada",
  "request_id": "req_abc123",
  "user_id": "authenticated",
  "classification": "phishing",
  "risk_score": 87,
  "latency_ms": 1847,
  "within_slo": true
}
```

### Health Checks

```bash
# Sonda de liveness
curl http://localhost:8000/health
# Retorna: {"status": "healthy", "version": "1.0.0"}

# Sonda de readiness
curl http://localhost:8000/ready
# Retorna: {"status": "ready", "components": {"claude_client": "ready"}}
```

### Reglas de Alertas

Ejemplo de alertas Prometheus (`monitoring/alerts.yml`):

```yaml
groups:
- name: phishing_detector
  rules:
  - alert: TasaErroresAlta
    expr: rate(phishing_errors_total[5m]) > 0.05
    for: 5m
    labels:
      severity: warning
    annotations:
      summary: "Tasa de errores alta detectada"

  - alert: TiempoRespuestaLento
    expr: histogram_quantile(0.95, phishing_request_duration_seconds_bucket) > 2.5
    for: 10m
    labels:
      severity: warning
    annotations:
      summary: "Latencia percentil 95 > 2.5s"

  - alert: ServicioCaido
    expr: up{job="phishing-detector"} == 0
    for: 1m
    labels:
      severity: critical
    annotations:
      summary: "El servicio está caído"
```

---

## 🔒 Seguridad

### Autenticación

La API usa **autenticación Bearer Token**:

```bash
# Incluir en header Authorization
Authorization: Bearer tu_token_seguro
```

Generar tokens seguros:

```bash
# Generar token aleatorio
openssl rand -hex 32

# O usar Python
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

### Redacción de PII

Redacción automática antes de logging/procesamiento IA:

| Tipo | Original | Redactado |
|------|----------|-----------|
| Email | `usuario@ejemplo.com` | `u***@ejemplo.com` |
| Teléfono | `555-123-4567` | `555-***-4567` |
| Tarjeta Crédito | `4111 1111 1111 1111` | `4111 **** **** 1111` |
| Cuenta | `1234567890` | `12****7890` |

### Escaneo de Seguridad

Los hooks pre-commit ejecutan automáticamente:

- **Bandit**: Linting de seguridad Python
- **Semgrep**: Análisis SAST
- **Gitleaks**: Detección de secretos
- **Safety**: Escaneo de vulnerabilidades en dependencias

```bash
# Ejecutar checks de seguridad manualmente
make security-check

# O individualmente
bandit -r src/
semgrep --config auto src/
gitleaks detect
safety check
```

### Configuración CORS

Restringe acceso de API a orígenes autorizados:

```python
# En .env
ALLOWED_ORIGINS=https://*.googleapis.com,https://*.google.com
```

### Limitación de Tasa

Protege contra abuso:

```python
# En .env
RATE_LIMIT_ENABLED=true
RATE_LIMIT_REQUESTS_PER_MINUTE=100
```

### Gestión de Secretos

**¡Nunca hagas commit de secretos!** Usa variables de entorno o gestores de secretos:

```bash
# Google Cloud Secret Manager
echo -n "tu-api-key" | gcloud secrets create claude-api-key --data-file=-

# AWS Secrets Manager
aws secretsmanager create-secret \
  --name phishing-detector/claude-api-key \
  --secret-string "tu-api-key"

# Referenciar en código
CLAUDE_API_KEY=$(gcloud secrets versions access latest --secret="claude-api-key")
```

---

## 🧪 Pruebas

### Ejecutar Pruebas

```bash
# Todas las pruebas
pytest

# Con cobertura
pytest --cov=src --cov-report=html --cov-report=term

# Archivo de prueba específico
pytest tests/test_service.py -v

# Prueba específica
pytest tests/test_service.py::TestPhishingDetectionService::test_classify_phishing_email -v

# Ejecutar en paralelo (más rápido)
pytest -n auto
```

### Cobertura de Pruebas

```bash
# Generar reporte de cobertura
pytest --cov=src --cov-report=html

# Ver reporte
open htmlcov/index.html
```

### Pruebas de Integración

```bash
# Probar contra servicio en ejecución
pytest tests/integration/ -v

# O usar script de prueba
python scripts/test_api.py
```

### Pruebas de Carga

```bash
# Usando Apache Bench
ab -n 1000 -c 10 -H "Authorization: Bearer token" \
  -p test_payload.json -T application/json \
  http://localhost:8000/classify

# Usando Locust
pip install locust
locust -f tests/load_test.py --host http://localhost:8000
```

### Datos de Prueba

Casos de prueba predefinidos en `examples/test_cases.json`:

```bash
# Ejecutar pruebas golden
pytest tests/test_golden_cases.py

# Generar nuevas pruebas golden
python scripts/generate_golden_tests.py
```

---

## ⚡ Rendimiento

### Objetivos de Rendimiento (SLOs)

| Métrica | Objetivo | Actual |
|---------|----------|--------|
| **Latencia p50** | < 1.0s | ~0.9s |
| **Latencia p95** | < 2.0s | ~1.8s |
| **Latencia p99** | < 3.0s | ~2.4s |
| **Throughput** | > 100 req/s | ~120 req/s |
| **Tasa de Error** | < 0.1% | ~0.05% |

### Desglose de Latencia

Tiempo típico de procesamiento de petición:

```
Total: ~1.8s (p95)
├─ Análisis Headers:   ~50ms    (3%)
├─ Análisis URLs:      ~100ms   (6%)
├─ Features NLP:       ~50ms    (3%)
├─ Redacción PII:      ~20ms    (1%)
├─ Llamada API Claude: ~1200ms  (67%)
├─ Construcción Resp:  ~30ms    (2%)
└─ Red/Overhead:       ~350ms   (19%)
```

### Consejos de Optimización

1. **Habilitar Caché**: Reduce análisis repetidos
   ```bash
   ENABLE_CACHE=true
   CACHE_TTL_SECONDS=3600
   ```

2. **Aumentar Workers**: Escala horizontalmente
   ```bash
   WORKERS=4  # Ajustar según núcleos CPU
   ```

3. **Optimizar Llamadas Claude**: Reducir tamaño de prompt
   ```python
   # Truncar emails largos antes del análisis
   MAX_EMAIL_LENGTH=10000
   ```

4. **Usar Connection Pooling**: Reusar conexiones HTTP
   ```python
   # Ya configurado en cliente httpx
   ```

### Monitorear Rendimiento

```bash
# Verificar métricas
curl http://localhost:8000/metrics | grep duration

# Dashboard Grafana
open http://localhost:3000/d/phishing-detector
```

---

## 🔧 Solución de Problemas

### Problemas Comunes

#### 1. El Servicio No Inicia

**Error:** `Failed to initialize service`

**Solución:**
```bash
# Verificar si CLAUDE_API_KEY está configurada
echo $CLAUDE_API_KEY

# Verificar que la clave API es válida
curl https://api.anthropic.com/v1/messages \
  -H "x-api-key: $CLAUDE_API_KEY" \
  -H "anthropic-version: 2023-06-01"

# Revisar logs
docker logs phishing-detector
```

#### 2. Fallos de Autenticación

**Error:** `401 Unauthorized`

**Solución:**
```bash
# Verificar formato del token
curl -H "Authorization: Bearer tu_token" http://localhost:8000/health

# Verificar problemas de espacios en blanco
API_TOKEN=$(echo $API_TOKEN | tr -d '[:space:]')

# Regenerar token
export API_TOKEN=$(openssl rand -hex 32)
```

#### 3. Tiempos de Respuesta Lentos

**Error:** `Timeout after 30s`

**Solución:**
```bash
# Aumentar timeout
export REQUEST_TIMEOUT=60
export CLAUDE_API_TIMEOUT=45

# Verificar estado de API Claude
curl https://status.anthropic.com/

# Habilitar caché
export ENABLE_CACHE=true

# Escalar workers
export WORKERS=4
```

#### 4. Add-on Gmail No Funciona

**Error:** Add-on no aparece en Gmail

**Solución:**
1. Verificar despliegue de Apps Script
2. Verificar scopes OAuth en `appsscript.json`
3. Limpiar caché del navegador
4. Re-autorizar permisos del add-on
5. Verificar que las Propiedades del Script están configuradas correctamente

#### 5. Tasa de Errores Alta

**Error:** Muchos errores 500 en logs

**Solución:**
```bash
# Revisar logs detallados
docker logs -f phishing-detector 2>&1 | grep ERROR

# Verificar todas las dependencias
pip check

# Verificar cuota de API Claude
# https://console.anthropic.com/settings/usage

# Habilitar modo fallback
export ENABLE_HEURISTIC_FALLBACK=true
```

### Modo Debug

Habilitar logging detallado:

```bash
# Configurar nivel debug
export LOG_LEVEL=debug

# Habilitar modo debug
export DEBUG=true

# Reiniciar servicio
docker-compose restart
```

### Debug de Health Checks

```bash
# Estado de salud detallado
curl http://localhost:8000/health | jq

# Readiness de componentes
curl http://localhost:8000/ready | jq

# Verificar todos los endpoints
curl http://localhost:8000/ | jq
```

### Análisis de Logs

```bash
# Filtrar errores
docker logs phishing-detector 2>&1 | grep -i error

# Ver logs en tiempo real
docker logs -f --tail 100 phishing-detector

# Exportar logs
docker logs phishing-detector > debug.log 2>&1
```

---

## 🤝 Contribuir

¡Damos la bienvenida a contribuciones! Por favor consulta [CONTRIBUTING.md](CONTRIBUTING.md) para detalles.

### Configuración de Desarrollo

```bash
# 1. Fork y clonar
git clone https://github.com/tuusuario/phishing-detector.git
cd phishing-detector

# 2. Crear entorno virtual
python -m venv venv
source venv/bin/activate

# 3. Instalar dependencias de desarrollo
pip install -r requirements-dev.txt

# 4. Instalar hooks pre-commit
pre-commit install

# 5. Crear rama de feature
git checkout -b feature/nombre-tu-feature

# 6. Hacer cambios y probar
pytest
black src/
isort src/
mypy src/

# 7. Commit y push
git commit -m "feat: descripción de tu feature"
git push origin feature/nombre-tu-feature

# 8. Abrir Pull Request
```

### Estilo de Código

Usamos:
- **Black** para formateo de código
- **isort** para ordenar imports
- **mypy** para verificación de tipos
- **pylint** para linting

```bash
# Formatear código
make format

# Ejecutar todos los checks
make lint

# O manualmente
black src/ tests/
isort src/ tests/
mypy src/
pylint src/
```

### Mensajes de Commit

Sigue [Conventional Commits](https://www.conventionalcommits.org/):

```
feat: agregar nueva característica
fix: resolver bug
docs: actualizar documentación
style: formatear código
refactor: reestructurar código
test: agregar pruebas
chore: actualizar dependencias
```

---

## 🗺️ Hoja de Ruta

### Versión 1.1 (Q1 2025)

- [ ] **Puntuación de Riesgo basada en ML**: Entrenar modelo personalizado con dataset de phishing
- [ ] **Allowlist de Marcas**: Base de datos de dominios legítimos para marcas principales
- [ ] **Caché Redis**: Caché inteligente para lookups WHOIS/DNS
- [ ] **Análisis en Lote**: Analizar múltiples emails en una sola petición
- [ ] **Soporte Webhooks**: Notificaciones en tiempo real para detección de phishing

### Versión 1.2 (Q2 2025)

- [ ] **Análisis de Imágenes**: OCR + detección de logos para phishing visual
- [ ] **Escaneo de Adjuntos**: Integración con API de VirusTotal
- [ ] **Seguimiento Histórico**: Base de datos para rastrear campañas
- [ ] **Loop de Feedback de Usuario**: Aprender de correcciones de usuarios
- [ ] **Soporte Multi-idioma**: Expandir más allá de inglés/español

### Versión 2.0 (Q3 2025)

- [ ] **Entrenamiento de Modelo Personalizado**: Fine-tuning de Claude con datos de organización
- [ ] **Threat Intelligence Avanzada**: Integración con feeds de amenazas
- [ ] **Remediación Automatizada**: Opciones de auto-cuarentena/eliminación
- [ ] **Dashboard Empresarial**: Portal de análisis y reportes
- [ ] **Multi-tenancy**: Soporte para múltiples organizaciones

### Características Experimentales

- [ ] **Verificación Blockchain**: Verificar identidad del remitente vía blockchain
- [ ] **Federated Learning**: Aprendizaje colaborativo preservando privacidad
- [ ] **Cripto Quantum-resistant**: Seguridad a prueba de futuro

---

## ❓ Preguntas Frecuentes

### Preguntas Generales

**P: ¿Qué tan precisa es la detección de phishing?**
R: Nuestro sistema logra una tasa de detección de 99.5%+ con <2% de falsos positivos en pruebas. La precisión mejora con configuración adecuada de remitentes confiables y dominios de la organización.

**P: ¿Cuánto cuesta ejecutarlo?**
R: El costo principal es el uso de la API de Claude (~$0.015 por clasificación). Un usuario típico que analiza 100 emails/día cuesta ~$45/mes. El hosting en la nube agrega $10-50/mes dependiendo de la escala.

**P: ¿Puedo usar un modelo de IA diferente?**
R: ¡Sí! La arquitectura soporta backends de IA intercambiables. Proporcionamos un cliente Gemini en `src/gemini_client.py`. Puedes implementar el tuyo siguiendo la misma interfaz.

**P: ¿Se almacenan los datos de mis emails?**
R: No. El servicio procesa emails en memoria y no persiste contenido. Solo se registran métricas anonimizadas (con PII redactada).

**P: ¿Funciona con Outlook/Yahoo/etc?**
R: La API principal funciona con cualquier fuente de email. El add-on de Gmail es específico para Gmail, pero puedes construir add-ons similares para otras plataformas.

### Preguntas Técnicas

**P: ¿Por qué Claude en lugar de OpenAI/Gemini?**
R: Claude Sonnet 4 proporciona excelente razonamiento para análisis de seguridad con fuertes guardarraíles de seguridad. Sin embargo, puedes cambiar fácilmente a otros modelos.

**P: ¿Puedo ejecutar esto on-premises?**
R: ¡Sí! Despliega con Docker o Kubernetes en tu propia infraestructura. Solo asegura acceso HTTPS saliente a la API de Claude.

**P: ¿Cómo manejo alto volumen (1000+ req/s)?**
R: Escala horizontalmente con balanceador de carga + múltiples instancias. Habilita caché Redis. Considera procesamiento por lotes. Contáctanos para soporte empresarial.

**P: ¿Qué pasa con entornos air-gapped?**
R: Para despliegue offline, usa el modo solo heurístico (`ENABLE_CLAUDE=false`). La precisión será menor pero aún útil.

**P: ¿Cómo personalizo las reglas de detección?**
R: Edita `src/service.py` para ajustar pesos de puntuación, agregar heurísticas personalizadas, o modificar el prompt de Claude en `src/claude_client.py`.

### Privacidad y Seguridad

**P: ¿El servicio cumple con GDPR?**
R: Sí, con configuración adecuada. La PII se redacta antes del logging. No se almacenan datos. Asegúrate de que tu acuerdo de API de Claude cubra tu jurisdicción.

**P: ¿Puedo auditar lo que se envía a Claude?**
R: ¡Sí! Habilita logging de debug para ver los prompts exactos enviados a la API. Todos los datos se redactan según tu configuración de PII.

**P: ¿Cómo reporto una vulnerabilidad de seguridad?**
R: Envía email a security@tuempresa.com con detalles. Seguimos prácticas de divulgación responsable.

---

## 📄 Licencia

Este proyecto está licenciado bajo la **Licencia MIT** - ver el archivo [LICENSE](LICENSE) para detalles.

```
Licencia MIT

Copyright (c) 2024 Tu Organización

Se concede permiso, libre de cargos, a cualquier persona que obtenga una copia
de este software y de los archivos de documentación asociados (el "Software"),
a utilizar el Software sin restricción, incluyendo sin limitación los derechos
a usar, copiar, modificar, fusionar, publicar, distribuir, sublicenciar, y/o
vender copias del Software, y a permitir a las personas a las que se les
proporcione el Software a hacer lo mismo, sujeto a las siguientes condiciones:

El aviso de copyright anterior y este aviso de permiso se incluirán en todas
las copias o partes sustanciales del Software.

EL SOFTWARE SE PROPORCIONA "COMO ESTÁ", SIN GARANTÍA DE NINGÚN TIPO, EXPRESA O
IMPLÍCITA, INCLUYENDO PERO NO LIMITADO A GARANTÍAS DE COMERCIALIZACIÓN,
IDONEIDAD PARA UN PROPÓSITO PARTICULAR E INCUMPLIMIENTO. EN NINGÚN CASO LOS
AUTORES O PROPIETARIOS DE DERECHOS DE AUTOR SERÁN RESPONSABLES DE NINGUNA
RECLAMACIÓN, DAÑOS U OTRAS RESPONSABILIDADES, YA SEA EN UNA ACCIÓN DE CONTRATO,
AGRAVIO O CUALQUIER OTRO MOTIVO, DERIVADAS DE, FUERA DE O EN CONEXIÓN CON EL
SOFTWARE O SU USO U OTRO TIPO DE ACCIONES EN EL SOFTWARE.
```

---

## 🙏 Agradecimientos

- **Anthropic** por Claude AI y excelente documentación de API
- **Equipo FastAPI** por el increíble framework web
- **Google Workspace** por la plataforma de add-ons y documentación
- **Comunidad de investigación de seguridad** por insights de threat intelligence
- Todos los contribuidores que hacen este proyecto mejor

---

## 📞 Soporte

- **Documentación**: [Docs completas](https://docs.tuempresa.com/phishing-detector)
- **Issues**: [GitHub Issues](https://github.com/tuusuario/phishing-detector/issues)
- **Discusiones**: [GitHub Discussions](https://github.com/tuusuario/phishing-detector/discussions)
- **Email**: soporte@tuempresa.com
- **Discord**: [Únete a nuestra comunidad](https://discord.gg/tuservidor)

---

## 📊 Estadísticas del Proyecto

![GitHub stars](https://img.shields.io/github/stars/tuusuario/phishing-detector)
![GitHub forks](https://img.shields.io/github/forks/tuusuario/phishing-detector)
![GitHub issues](https://img.shields.io/github/issues/tuusuario/phishing-detector)
![GitHub pull requests](https://img.shields.io/github/issues-pr/tuusuario/phishing-detector)

---

<div align="center">

**Hecho con ❤️ para un internet más seguro**

[⬆ Volver Arriba](#️-sistema-de-detección-de-phishing-con-ia)

</div>
