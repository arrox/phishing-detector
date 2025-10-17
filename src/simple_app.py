"""
Simple FastAPI app for testing Cloud Run deployment
"""
import os
import time
from typing import Dict, Any, List, Optional
from fastapi import FastAPI, File, UploadFile, HTTPException
from pydantic import BaseModel
import uvicorn

# Create FastAPI app
app = FastAPI(
    title="Phishing Detection API - Test Version",
    description="Simplified version for testing Cloud Run deployment",
    version="1.0.0-test",
    docs_url="/docs",
    redoc_url="/redoc"
)

class HealthResponse(BaseModel):
    status: str
    service: str
    timestamp: int
    version: str

class GmailAnalysisRequest(BaseModel):
    """Request for Gmail email analysis"""
    email_headers: str
    email_body: str
    sender: str
    subject: str
    attachments: Optional[List[Dict[str, Any]]] = []

class EmlAnalysisResponse(BaseModel):
    """Response for email analysis"""
    classification: str
    risk_score: int
    analysis: str
    recommendations: List[str]
    technical_details: Dict[str, Any]
    category_explanation: str = ""

@app.get("/")
async def root() -> Dict[str, Any]:
    """Root endpoint with service information."""
    return {
        "service": "Phishing Detection API - Test Version",
        "status": "🚀 RUNNING SUCCESSFULLY",
        "version": "1.0.0-test",
        "environment": os.getenv("ENVIRONMENT", "not-set"),
        "message": "¡Deployment a producción exitoso con Claude API! 🎉",
        "docs": "/docs",
        "health": "/health", 
        "ready": "/ready",
        "test": "/test",
        "analyze_gmail": "POST /analyze/gmail",
        "analyze_eml": "POST /analyze/eml"
    }

@app.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    """Health check endpoint for Cloud Run."""
    return HealthResponse(
        status="healthy",
        service="phishing-detection-test",
        timestamp=int(time.time()),
        version="1.0.0-test"
    )

@app.get("/ready")
async def ready() -> Dict[str, Any]:
    """Readiness check endpoint for Cloud Run."""
    return {
        "status": "ready",
        "service": "phishing-detection-test",
        "timestamp": int(time.time()),
        "message": "Service is ready to handle requests"
    }

@app.get("/test")
async def test() -> Dict[str, Any]:
    """Test endpoint to verify functionality and environment."""
    env_vars = {
        "ENVIRONMENT": os.getenv("ENVIRONMENT", "not-set"),
        "LOG_LEVEL": os.getenv("LOG_LEVEL", "not-set"),
        "WORKERS": os.getenv("WORKERS", "not-set"),
        "CLAUDE_API_KEY": "✅ set" if os.getenv("CLAUDE_API_KEY") else "❌ not-set",
        "AUTH_TOKEN": "✅ set" if os.getenv("AUTH_TOKEN") else "❌ not-set",
        "HOST": os.getenv("HOST", "not-set"),
        "PORT": os.getenv("PORT", "not-set")
    }
    
    return {
        "message": "🧪 Test endpoint working perfectly!",
        "environment_variables": env_vars,
        "deployment_status": "✅ SUCCESSFUL",
        "timestamp": int(time.time()),
        "cloud_run": "✅ RUNNING"
    }

@app.get("/ping")
async def ping() -> Dict[str, str]:
    """Simple ping endpoint."""
    return {"ping": "pong", "status": "ok"}

@app.post("/classify")
async def classify_simple() -> Dict[str, Any]:
    """Simple phishing classification endpoint with basic Claude functionality."""
    claude_api_key = os.getenv("CLAUDE_API_KEY")
    
    if not claude_api_key or claude_api_key == "placeholder-claude-key-configure-me":
        return {
            "classification": "demo",
            "message": "🚀 Claude Sonnet 4 migration successful!",
            "status": "API key not configured - demo mode",
            "instructions": "Configure CLAUDE_API_KEY_PROD secret for full functionality",
            "improvements": [
                "Upgraded from Gemini to Claude Sonnet 4",
                "Enhanced phishing detection capabilities",
                "Improved analysis prompts",
                "Better security recommendations"
            ]
        }
    else:
        # Try basic Claude test
        try:
            from anthropic import AsyncAnthropic
            client = AsyncAnthropic(api_key=claude_api_key)
            
            # Simple test message
            test_response = await client.messages.create(
                model="claude-sonnet-4-20250514",
                max_tokens=100,
                messages=[{
                    "role": "user", 
                    "content": "This is a test. Respond with: Advanced AI phishing detection is working correctly."
                }]
            )
            
            return {
                "classification": "working",
                "message": "🎯 Advanced AI successfully tested!",
                "status": "API key working",
                "api_key_status": "✅ Verified",
                "ai_response": test_response.content[0].text,
                "test_time": int(time.time())
            }
            
        except Exception as e:
            return {
                "classification": "error",
                "message": "❌ AI API test failed",
                "status": "API key configured but not working",
                "api_key_status": "⚠️ Invalid or expired",
                "error": str(e)[:200]
            }

# Advanced Security Analysis Functions
def detect_typosquatting(sender_domain: str, content: str) -> List[str]:
    """
    Detect potential typosquatting domains and suspicious patterns.
    Returns list of alerts/indicators found.
    """
    alerts = []
    
    # Common legitimate domains for comparison
    legitimate_domains = {
        'paypal.com', 'amazon.com', 'netflix.com', 'microsoft.com', 'google.com',
        'apple.com', 'facebook.com', 'twitter.com', 'instagram.com', 'linkedin.com',
        'ebay.com', 'spotify.com', 'adobe.com', 'dropbox.com', 'github.com',
        'stackoverflow.com', 'reddit.com', 'zoom.us', 'salesforce.com'
    }
    
    # Check for character substitution patterns
    suspicious_patterns = {
        'paypal': ['paypaI', 'paypaJ', 'payp4l', 'payp-al', 'pqypal', 'paypaI.com'],
        'amazon': ['arnazon', 'amazom', 'amaz0n', 'amaozn', 'amazon-'],
        'netflix': ['netfl1x', 'netfIix', 'netf1ix', 'netfIix', 'netflix-'],
        'microsoft': ['microsft', 'mlcrosoft', 'micr0soft', 'microsoft-'],
        'google': ['goog1e', 'googIe', 'g00gle', 'googlel', 'google-'],
        'apple': ['appIe', 'app1e', 'appl3', 'apple-', 'applle'],
        'facebook': ['faceb00k', 'facebbok', 'face-book', 'facebook-'],
        'github': ['glthub', 'github-', 'gith4b', 'githulb']
    }
    
    domain_lower = sender_domain.lower()
    
    # Check for exact suspicious patterns
    for legit, variations in suspicious_patterns.items():
        if any(var in domain_lower for var in variations):
            alerts.append(f"Posible typosquatting de {legit}.com detectado en dominio")
    
    # Check for domain-content mismatch
    content_lower = content.lower()
    
    # Organizations mentioned vs actual domain
    org_mentions = {
        'paypal': ['paypal', 'cuenta paypal', 'pago paypal'],
        'amazon': ['amazon', 'pedido amazon', 'compra amazon'],
        'netflix': ['netflix', 'suscripción netflix', 'cuenta netflix'],
        'microsoft': ['microsoft', 'office 365', 'outlook', 'windows'],
        'google': ['google', 'gmail', 'cuenta google', 'google drive'],
        'apple': ['apple', 'icloud', 'app store', 'itunes', 'apple id'],
        'facebook': ['facebook', 'meta', 'cuenta facebook'],
        'github': ['github', 'repositorio', 'commit', 'pull request']
    }
    
    for org, mentions in org_mentions.items():
        if any(mention in content_lower for mention in mentions):
            expected_domain = f"{org}.com"
            if expected_domain not in domain_lower and org not in domain_lower:
                alerts.append(f"Email menciona {org.title()} pero dominio no coincide")
    
    # Check for suspicious TLDs with legitimate brands
    suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.top', '.click', '.download', '.stream']
    if any(tld in domain_lower for tld in suspicious_tlds):
        alerts.append(f"TLD sospechoso detectado: {domain_lower}")
    
    # Check for homograph attacks (similar-looking characters)
    if any(char in domain_lower for char in ['а', 'о', 'р', 'е', 'х', 'с']):  # Cyrillic chars
        alerts.append("Posibles caracteres homógrafos (Cyrillic) detectados")
    
    return alerts

def analyze_display_name_spoofing(sender: str) -> Dict[str, Any]:
    """
    Analyze display name spoofing patterns.
    Returns dictionary with spoofing analysis results.
    """
    import re
    
    result = {
        'spoofing_detected': False,
        'indicators': [],
        'display_name': '',
        'email_address': '',
        'mismatch_severity': 'low'
    }
    
    # Extract display name and email address
    display_match = re.match(r'([^<]+)<([^>]+)>', sender.strip())
    if display_match:
        result['display_name'] = display_match.group(1).strip()
        result['email_address'] = display_match.group(2).strip()
    else:
        result['email_address'] = sender.strip()
        return result
    
    display_name = result['display_name'].lower()
    email_address = result['email_address'].lower()
    
    # Extract domain from email
    domain_match = re.search(r'@([\w.-]+)', email_address)
    email_domain = domain_match.group(1) if domain_match else ""
    
    # Common spoofed organizations
    spoofed_orgs = {
        'paypal': ['paypal.com'],
        'amazon': ['amazon.com', 'amazon.es'],
        'netflix': ['netflix.com'],
        'microsoft': ['microsoft.com', 'outlook.com', 'hotmail.com'],
        'google': ['google.com', 'gmail.com'],
        'apple': ['apple.com', 'icloud.com'],
        'facebook': ['facebook.com', 'meta.com'],
        'ebay': ['ebay.com'],
        'linkedin': ['linkedin.com'],
        'twitter': ['twitter.com', 'x.com'],
        'instagram': ['instagram.com'],
        'spotify': ['spotify.com'],
        'adobe': ['adobe.com'],
        'dropbox': ['dropbox.com'],
        'github': ['github.com'],
        'zoom': ['zoom.us']
    }
    
    # Check for organization spoofing
    for org, legitimate_domains in spoofed_orgs.items():
        org_variations = [org, f"{org} security", f"{org} support", f"{org} team", f"{org} notification"]
        
        if any(variation in display_name for variation in org_variations):
            if not any(domain in email_domain for domain in legitimate_domains):
                result['spoofing_detected'] = True
                result['indicators'].append(f"Display name menciona {org.title()} pero email no es de dominio oficial")
                result['mismatch_severity'] = 'high'
    
    # Check for suspicious keywords in display name
    suspicious_keywords = [
        'security', 'support', 'team', 'notification', 'alert', 'verification',
        'account', 'billing', 'payment', 'suspended', 'expired', 'urgent'
    ]
    
    if any(keyword in display_name for keyword in suspicious_keywords):
        generic_domains = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'icloud.com']
        if any(domain in email_domain for domain in generic_domains):
            result['spoofing_detected'] = True
            result['indicators'].append("Nombre corporativo desde dominio personal/gratuito")
            result['mismatch_severity'] = 'medium'
    
    # Check for impersonation patterns
    if result['display_name'] and result['email_address']:
        # If display name looks corporate but email is personal
        corporate_indicators = ['inc', 'ltd', 'corp', 'company', 'team', 'support', 'security']
        if any(indicator in display_name for indicator in corporate_indicators):
            if email_domain in ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com']:
                result['spoofing_detected'] = True
                result['indicators'].append("Display name corporativo con email personal")
    
    return result

def categorize_domain(domain: str) -> str:
    """
    Categorize domain type for security analysis.
    Returns: 'personal', 'corporate_verified', 'suspicious_tld', 'unknown'
    """
    domain_lower = domain.lower()

    # Personal/free email providers
    personal_providers = [
        'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'icloud.com',
        'protonmail.com', 'mail.com', 'aol.com', 'yandex.com', 'zoho.com'
    ]

    # Suspicious TLDs commonly used in phishing
    suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.top', '.click', '.download', '.stream', '.xyz', '.gq']

    # Small list of verified corporate domains (only major tech/financial)
    verified_corporate = [
        'paypal.com', 'amazon.com', 'netflix.com', 'microsoft.com',
        'apple.com', 'facebook.com', 'meta.com', 'twitter.com', 'x.com',
        'linkedin.com', 'github.com', 'dropbox.com', 'spotify.com',
        'adobe.com', 'salesforce.com', 'zoom.us'
    ]

    # Check categories
    if any(domain_lower.endswith(provider) for provider in personal_providers):
        return "personal"
    elif any(domain_lower.endswith(tld) for tld in suspicious_tlds):
        return "suspicious_tld"
    elif any(domain_lower.endswith(corp) for corp in verified_corporate):
        return "corporate_verified"
    else:
        return "unknown"

def calculate_security_score(
    typosquatting_alerts: List[str],
    spoofing_analysis: Dict[str, Any],
    domain_category: str
) -> int:
    """
    Calculate security alert score (0-100) based on detected threats.
    Higher score = more dangerous.
    """
    score = 0

    # Typosquatting alerts (very serious)
    if typosquatting_alerts:
        score += len(typosquatting_alerts) * 35
        score = min(score, 70)  # Cap from typosquatting alone

    # Display name spoofing
    if spoofing_analysis['spoofing_detected']:
        severity = spoofing_analysis['mismatch_severity']
        if severity == 'high':
            score += 30
        elif severity == 'medium':
            score += 20
        else:
            score += 10

    # Suspicious TLD adds risk
    if domain_category == 'suspicious_tld':
        score += 25

    return min(score, 100)

def analyze_commercial_legitimacy(body: str, sender_domain: str) -> Dict[str, Any]:
    """
    Analyze if email shows signs of legitimate commercial marketing.
    Returns legitimacy indicators and score.
    """
    import re

    indicators = {
        'has_unsubscribe': False,
        'has_physical_address': False,
        'has_company_info': False,
        'marketing_infrastructure': False,
        'has_privacy_policy': False
    }

    body_lower = body.lower()

    # 1. Unsubscribe link (required by CAN-SPAM Act)
    unsubscribe_patterns = [
        r'unsubscribe', r'darse de baja', r'cancelar suscripción',
        r'opt[-\s]?out', r'remove.*list', r'stop receiving'
    ]
    indicators['has_unsubscribe'] = any(
        re.search(pattern, body_lower) for pattern in unsubscribe_patterns
    )

    # 2. Physical address (required by law)
    address_patterns = [
        r'\d+\s+[\w\s]{3,}(?:street|st|avenue|ave|road|rd|blvd|calle|avenida)',
        r'(?:city|ciudad)[\s:]+\w+',
        r'\b\d{5}(?:[-\s]\d{4})?\b',  # ZIP code
        r'\b[A-Z]{2}\s+\d{5}\b'  # State + ZIP
    ]
    indicators['has_physical_address'] = any(
        re.search(pattern, body_lower, re.I) for pattern in address_patterns
    )

    # 3. Company information
    company_patterns = [
        r'©.*(?:19|20)\d{2}',  # Copyright
        r'all rights reserved',
        r'privacy policy',
        r'política de privacidad',
        r'terms (?:and|&) conditions'
    ]
    indicators['has_company_info'] = any(
        re.search(pattern, body_lower) for pattern in company_patterns
    )

    # 4. Marketing infrastructure domains
    marketing_domains = [
        'mailchimp', 'sendgrid', 'constantcontact', 'awstrack', 'amazonses',
        'marketing', 'newsletter', 'campaign', 'email-', 'mktg', 'promo'
    ]
    indicators['marketing_infrastructure'] = any(
        domain in sender_domain.lower() for domain in marketing_domains
    )

    # 5. Privacy policy link
    privacy_patterns = [r'privacy\s*policy', r'política\s*de\s*privacidad']
    indicators['has_privacy_policy'] = any(
        re.search(pattern, body_lower) for pattern in privacy_patterns
    )

    # Calculate legitimacy score (0-100)
    legitimacy_score = sum(indicators.values()) * 20  # Each indicator = 20 points

    return {
        'indicators': indicators,
        'legitimacy_score': legitimacy_score,
        'likely_legitimate_marketing': legitimacy_score >= 40
    }

def extract_strategic_content(body: str, max_tokens: int = 1000) -> str:
    """
    Extract strategic content from email body for analysis.
    Prioritizes: start, critical keywords sections, and end.
    """
    if len(body) <= max_tokens:
        return body

    # Extract beginning (context)
    start = body[:400]

    # Extract end (call-to-action usually here)
    end = body[-300:]

    # Find sections with critical keywords
    keywords = [
        'click', 'verify', 'urgent', 'account', 'password', 'suspended',
        'confirmar', 'verificar', 'urgente', 'cuenta', 'contraseña',
        'payment', 'pago', 'billing', 'factura', 'suspended', 'suspendida'
    ]

    keyword_sections = []
    body_lower = body.lower()

    for keyword in keywords:
        pos = body_lower.find(keyword)
        if pos != -1 and pos > 400:  # Not already in start section
            # Extract context around keyword (150 chars each side)
            start_pos = max(0, pos - 150)
            end_pos = min(len(body), pos + 150)
            section = body[start_pos:end_pos]
            if section not in keyword_sections:  # Avoid duplicates
                keyword_sections.append(section)
                if len(keyword_sections) >= 2:  # Max 2 sections
                    break

    # Combine sections
    strategic_content = f"{start}\n\n"
    if keyword_sections:
        strategic_content += "[SECCIONES CRÍTICAS]\n"
        strategic_content += "\n...\n".join(keyword_sections)
        strategic_content += "\n\n"
    strategic_content += f"[FINAL DEL EMAIL]\n{end}"

    return strategic_content[:max_tokens]

def calculate_final_risk_score(
    security_score: int,
    commercial_legitimacy: int,
    classification: str,
    has_sensitive_request: bool
) -> int:
    """
    Calculate final adjusted risk score based on multiple factors.
    """
    base_scores = {
        'phishing': 78,
        'suspicious': 55,
        'spam': 25,
        'safe': 12
    }

    base = base_scores.get(classification, 50)

    # Adjust based on security alerts
    if security_score > 70:
        base = max(base, 70)  # Minimum 70 if critical alerts
    elif security_score > 40:
        base = max(base, 45)  # Minimum 45 if moderate alerts

    # Adjust SPAM classification if lacks commercial legitimacy
    if classification == 'spam' and commercial_legitimacy < 30:
        base = 50  # Suspicious if classified as SPAM without legitimacy

    # Boost if requests sensitive data
    if has_sensitive_request and security_score > 30:
        base = max(base, 65)

    return min(base, 100)

@app.post("/analyze/gmail", response_model=EmlAnalysisResponse)
async def analyze_gmail_email(request: GmailAnalysisRequest) -> EmlAnalysisResponse:
    """Analyze email from Gmail addon integration."""
    claude_api_key = os.getenv("CLAUDE_API_KEY")
    
    if not claude_api_key or claude_api_key == "placeholder-claude-key-configure-me":
        return EmlAnalysisResponse(
            classification="demo",
            risk_score=0,
            analysis="🚀 Demo mode: Claude API key not configured. Configure CLAUDE_API_KEY_PROD for real analysis.",
            recommendations=["Configure Claude API key", "Test with real credentials"],
            technical_details={"mode": "demo", "claude_configured": False}
        )
    
    try:
        from anthropic import AsyncAnthropic
        client = AsyncAnthropic(api_key=claude_api_key)
        
        # Advanced security analysis
        import re
        sender_lower = request.sender.lower().strip()
        domain_match = re.search(r'@([\w.-]+)', sender_lower)
        sender_domain = domain_match.group(1) if domain_match else "unknown"
        
        # Analyze potential security threats
        typosquatting_analysis = detect_typosquatting(sender_domain, request.email_body + " " + request.subject)
        spoofing_analysis = analyze_display_name_spoofing(request.sender)

        # Categorize domain (replaces problematic trusted_domains list)
        domain_category = categorize_domain(sender_domain)

        # Calculate security alert score
        security_score = calculate_security_score(
            typosquatting_analysis,
            spoofing_analysis,
            domain_category
        )

        # Analyze commercial legitimacy for SPAM differentiation
        commercial_analysis = analyze_commercial_legitimacy(request.email_body, sender_domain)

        # Extract strategic content (prioritizes critical sections)
        strategic_content = extract_strategic_content(request.email_body, max_tokens=1000)
        
        # Create improved analysis prompt with examples and chain-of-thought
        analysis_prompt = f"""
Eres un analista experto de ciberseguridad. Analiza este email siguiendo estos pasos:

PASO 1 - ANÁLISIS TÉCNICO DE SEGURIDAD:
Puntuación de alertas: {security_score}/100 puntos
Categoría de dominio: {domain_category}
Typosquatting: {'; '.join(typosquatting_analysis) if typosquatting_analysis else 'No detectado'}
Display Name Spoofing: {'DETECTADO - ' + '; '.join(spoofing_analysis['indicators']) if spoofing_analysis['spoofing_detected'] else 'No detectado'}

INTERPRETACIÓN:
- Puntuación >70: MUY PROBABLE PHISHING (alertas críticas)
- Puntuación 40-70: REVISAR CON CUIDADO (alertas moderadas)
- Puntuación <40: Bajo riesgo técnico

PASO 2 - ANÁLISIS DE LEGITIMIDAD COMERCIAL:
Puntuación de legitimidad: {commercial_analysis['legitimacy_score']}/100
Indicadores de marketing legítimo:
- Link unsubscribe: {'SÍ' if commercial_analysis['indicators']['has_unsubscribe'] else 'NO'}
- Dirección física: {'SÍ' if commercial_analysis['indicators']['has_physical_address'] else 'NO'}
- Info de compañía: {'SÍ' if commercial_analysis['indicators']['has_company_info'] else 'NO'}
- Infraestructura marketing: {'SÍ' if commercial_analysis['indicators']['marketing_infrastructure'] else 'NO'}

PASO 3 - ANÁLISIS DE CONTENIDO:
¿Solicita información sensible? (credenciales, dinero, datos personales)
¿Usa ingeniería social? (urgencia, amenazas, ofertas irreales)
¿Hay coherencia entre dominio y organización mencionada?

PASO 4 - EJEMPLOS DE DECISIÓN:

EJEMPLO 1 - PHISHING:
Email: "PayPal Security" <atacante@gmail.com>
Contenido: "Su cuenta ha sido suspendida. Verifique su password"
Decisión: PHISHING
Razón: Display name spoofing (high) + dominio personal + solicita credenciales

EJEMPLO 2 - SPAM LEGÍTIMO:
Email: newsletter@empresa-marketing.com
Contenido: "Oferta 50% descuento en productos" + link unsubscribe + dirección física
Decisión: SPAM
Razón: Legitimidad comercial 60/100 + no solicita datos sensibles + solo publicidad

EJEMPLO 3 - SOSPECHOSO:
Email: "Netflix Billing" <billing-dept@netfl1x.com>
Contenido: "Su suscripción expirará pronto"
Decisión: SOSPECHOSO
Razón: Typosquatting detectado (netfl1x vs netflix) + urgencia artificial

EJEMPLO 4 - SEGURO:
Email: notifications@netflix.com
Contenido: "Tu serie favorita tiene nuevo capítulo"
Decisión: SEGURO
Razón: Dominio verificado + contenido coherente + no solicita acción sensible

PASO 5 - ANALIZA EL EMAIL ACTUAL:

📧 EMAIL A ANALIZAR:
Remitente: {request.sender}
Dominio: {sender_domain} ({domain_category})
Asunto: {request.subject}
Contenido estratégico:
{strategic_content}
Adjuntos: {len(request.attachments)}

CRITERIOS FINALES (usa el razonamiento de los ejemplos):
- PHISHING (75-78): Alertas >70 O (solicita datos sensibles + legitimidad <40)
- SOSPECHOSO (50-55): Alertas 40-70 O señales mixtas sin certeza
- SPAM (22-25): Legitimidad ≥40 + solo publicidad + NO solicita datos sensibles
- SEGURO (12-18): Alertas <40 + dominio-contenido coherente + no solicita acción sensible

FORMATO DE RESPUESTA:
1. Breve razonamiento paso a paso (2-3 líneas)
2. CLASIFICACIÓN FINAL: [SEGURO/SPAM/SOSPECHOSO/PHISHING]
"""
        
        response = await client.messages.create(
            model="claude-sonnet-4-20250514",
            max_tokens=1000,
            messages=[{"role": "user", "content": analysis_prompt}]
        )
        
        analysis_text = response.content[0].text

        # Extract classification with improved categorization
        analysis_lower = analysis_text.lower()

        # Detect if content requests sensitive information
        sensitive_keywords = ['password', 'contraseña', 'credential', 'account number', 'número de cuenta',
                            'verify', 'verificar', 'click here', 'clic aquí', 'payment', 'pago']
        has_sensitive_request = any(keyword in request.email_body.lower() for keyword in sensitive_keywords)

        # Look for Claude's final classification first
        if "clasificación final: phishing" in analysis_lower:
            classification = "phishing"
            category_explanation = "Intento de fraude malicioso confirmado"
            recommendations = [
                "🚨 NO hagas clic en ningún enlace de este correo",
                "🗑️ Elimina este mensaje inmediatamente",
                "📞 Reporta este intento de fraude a tu empresa/banco"
            ]
        elif "clasificación final: sospechoso" in analysis_lower:
            classification = "suspicious"
            category_explanation = "Posible phishing que requiere verificación"
            recommendations = [
                "🔍 Verifica la identidad del remitente por otro medio",
                "⚠️ No proporciones información personal hasta confirmar",
                "📞 Contacta directamente a la organización si es importante"
            ]
        elif "clasificación final: spam" in analysis_lower:
            classification = "spam"
            category_explanation = "Correo comercial no deseado pero no malicioso"
            recommendations = [
                "📧 Puedes marcar como spam o eliminar",
                "🚫 Usa la opción 'Darse de baja' si es de empresa conocida",
                "🛡️ No es peligroso, solo molesto"
            ]
        elif "clasificación final: seguro" in analysis_lower:
            classification = "safe"
            category_explanation = "Correo legítimo y confiable"
            recommendations = [
                "✅ Este correo parece legítimo y seguro",
                "👍 Puedes proceder con normalidad",
                "🛡️ Mantente siempre alerta con futuros correos"
            ]
        else:
            # Improved fallback based on security_score
            if security_score > 70:
                classification = "phishing"
                category_explanation = "Alertas de seguridad críticas detectadas"
                recommendations = [
                    "🚨 NO hagas clic en ningún enlace",
                    "🗑️ Elimina este mensaje",
                    "📞 Reporta este intento de fraude"
                ]
            elif security_score > 40:
                classification = "suspicious"
                category_explanation = "Alertas de seguridad moderadas"
                recommendations = [
                    "🔍 Verifica el remitente cuidadosamente",
                    "⚠️ No proporciones información personal",
                    "📞 Contacta directamente si es importante"
                ]
            elif commercial_analysis['legitimacy_score'] >= 40 and not has_sensitive_request:
                classification = "spam"
                category_explanation = "Email comercial sin señales maliciosas"
                recommendations = [
                    "📧 Marca como spam",
                    "🚫 Darse de baja si es legítimo",
                    "🛡️ No es peligroso, solo publicidad"
                ]
            else:
                classification = "suspicious"
                category_explanation = "Clasificación conservadora por precaución"
                recommendations = [
                    "🔍 Verifica el remitente",
                    "⚠️ Mantén precaución",
                    "📞 Contacta directamente si es necesario"
                ]

        # Calculate final adjusted risk score
        risk_score = calculate_final_risk_score(
            security_score,
            commercial_analysis['legitimacy_score'],
            classification,
            has_sensitive_request
        )
            
        return EmlAnalysisResponse(
            classification=classification,
            risk_score=risk_score,
            analysis=analysis_text,
            recommendations=recommendations,
            category_explanation=category_explanation,
            technical_details={
                "ai_model": "claude-sonnet-4-enhanced",
                "sender_domain": sender_domain,
                "domain_category": domain_category,
                "security_score": security_score,
                "commercial_legitimacy": commercial_analysis['legitimacy_score'],
                "has_sensitive_request": has_sensitive_request,
                "typosquatting_alerts": typosquatting_analysis,
                "spoofing_analysis": spoofing_analysis,
                "commercial_indicators": commercial_analysis['indicators'],
                "analysis_time": int(time.time()),
                "sender": request.sender,
                "attachments_count": len(request.attachments)
            }
        )
        
    except Exception as e:
        return EmlAnalysisResponse(
            classification="error",
            risk_score=50,
            analysis=f"Error en análisis: {str(e)[:100]}",
            recommendations=["Contactar soporte técnico", "Intentar nuevamente"],
            technical_details={"error": str(e)[:200], "status": "failed"}
        )

@app.post("/analyze/eml", response_model=EmlAnalysisResponse)
async def analyze_eml_file(file: UploadFile = File(...)) -> EmlAnalysisResponse:
    """Analyze uploaded EML email file."""
    claude_api_key = os.getenv("CLAUDE_API_KEY")
    
    if not file.filename.endswith('.eml'):
        raise HTTPException(status_code=400, detail="Only .eml files are supported")
    
    if not claude_api_key or claude_api_key == "placeholder-claude-key-configure-me":
        return EmlAnalysisResponse(
            classification="demo",
            risk_score=0,
            analysis="🚀 Demo mode: Claude API key not configured. Upload successful but analysis disabled.",
            recommendations=["Configure Claude API key", "Test with real credentials"],
            technical_details={"mode": "demo", "file_size": file.size, "filename": file.filename}
        )
    
    try:
        # Read EML file content as text
        content = await file.read()
        
        try:
            # Simple text parsing of EML content
            content_str = content.decode('utf-8', errors='ignore')
            
            # Extract basic components with simple string parsing
            lines = content_str.split('\n')
            
            sender = "Unknown"
            subject = "No Subject"
            headers = ""
            body_text = ""
            in_body = False
            
            for i, line in enumerate(lines[:200]):  # Limit parsing to first 200 lines
                if line.startswith('From:'):
                    sender = line[5:].strip()[:100]
                elif line.startswith('Subject:'):
                    subject = line[8:].strip()[:100]
                elif not in_body and line.strip() == '':
                    in_body = True
                    headers = '\n'.join(lines[:i])[:2000]
                elif in_body:
                    body_text += line + '\n'
                    if len(body_text) > 2000:
                        break
            
            # Simple attachment detection
            attachment_count = content_str.lower().count('content-disposition: attachment')
                        
        except Exception as parse_error:
            return EmlAnalysisResponse(
                classification="error",
                risk_score=0,
                analysis=f"Error parsing EML file: {str(parse_error)[:100]}",
                recommendations=["Verificar formato del archivo", "Usar archivo EML válido"],
                technical_details={"parse_error": str(parse_error)[:200]}
            )
        
        # Analyze with Claude
        from anthropic import AsyncAnthropic
        client = AsyncAnthropic(api_key=claude_api_key)
        
        # Advanced security analysis
        import re
        sender_lower = sender.lower().strip()
        domain_match = re.search(r'@([\w.-]+)', sender_lower)
        sender_domain = domain_match.group(1) if domain_match else "unknown"
        
        # Analyze potential security threats
        typosquatting_analysis = detect_typosquatting(sender_domain, body_text + " " + subject)
        spoofing_analysis = analyze_display_name_spoofing(sender)

        # Categorize domain
        domain_category = categorize_domain(sender_domain)

        # Calculate security alert score
        security_score = calculate_security_score(
            typosquatting_analysis,
            spoofing_analysis,
            domain_category
        )

        # Analyze commercial legitimacy
        commercial_analysis = analyze_commercial_legitimacy(body_text, sender_domain)

        # Extract strategic content
        strategic_content = extract_strategic_content(body_text, max_tokens=1000)

        # Extract display name if present
        display_name_match = re.match(r'([^<]+)<', sender)
        display_name = display_name_match.group(1).strip() if display_name_match else ""

        # Create improved analysis prompt with examples and chain-of-thought
        analysis_prompt = f"""
Eres un analista experto de ciberseguridad. Analiza este email siguiendo estos pasos:

PASO 1 - ANÁLISIS TÉCNICO DE SEGURIDAD:
Puntuación de alertas: {security_score}/100 puntos
Categoría de dominio: {domain_category}
Typosquatting: {'; '.join(typosquatting_analysis) if typosquatting_analysis else 'No detectado'}
Display Name Spoofing: {'DETECTADO - ' + '; '.join(spoofing_analysis['indicators']) if spoofing_analysis['spoofing_detected'] else 'No detectado'}

INTERPRETACIÓN:
- Puntuación >70: MUY PROBABLE PHISHING (alertas críticas)
- Puntuación 40-70: REVISAR CON CUIDADO (alertas moderadas)
- Puntuación <40: Bajo riesgo técnico

PASO 2 - ANÁLISIS DE LEGITIMIDAD COMERCIAL:
Puntuación de legitimidad: {commercial_analysis['legitimacy_score']}/100
Indicadores de marketing legítimo:
- Link unsubscribe: {'SÍ' if commercial_analysis['indicators']['has_unsubscribe'] else 'NO'}
- Dirección física: {'SÍ' if commercial_analysis['indicators']['has_physical_address'] else 'NO'}
- Info de compañía: {'SÍ' if commercial_analysis['indicators']['has_company_info'] else 'NO'}
- Infraestructura marketing: {'SÍ' if commercial_analysis['indicators']['marketing_infrastructure'] else 'NO'}

PASO 3 - ANÁLISIS DE CONTENIDO:
¿Solicita información sensible? (credenciales, dinero, datos personales)
¿Usa ingeniería social? (urgencia, amenazas, ofertas irreales)
¿Hay coherencia entre dominio y organización mencionada?

PASO 4 - EJEMPLOS DE DECISIÓN:

EJEMPLO 1 - PHISHING:
Email: "PayPal Security" <atacante@gmail.com>
Contenido: "Su cuenta ha sido suspendida. Verifique su password"
Decisión: PHISHING
Razón: Display name spoofing (high) + dominio personal + solicita credenciales

EJEMPLO 2 - SPAM LEGÍTIMO:
Email: newsletter@empresa-marketing.com
Contenido: "Oferta 50% descuento en productos" + link unsubscribe + dirección física
Decisión: SPAM
Razón: Legitimidad comercial 60/100 + no solicita datos sensibles + solo publicidad

EJEMPLO 3 - SOSPECHOSO:
Email: "Netflix Billing" <billing-dept@netfl1x.com>
Contenido: "Su suscripción expirará pronto"
Decisión: SOSPECHOSO
Razón: Typosquatting detectado (netfl1x vs netflix) + urgencia artificial

EJEMPLO 4 - SEGURO:
Email: notifications@netflix.com
Contenido: "Tu serie favorita tiene nuevo capítulo"
Decisión: SEGURO
Razón: Dominio verificado + contenido coherente + no solicita acción sensible

PASO 5 - ANALIZA EL EMAIL ACTUAL:

📧 EMAIL A ANALIZAR:
Remitente: {sender}
Dominio: {sender_domain} ({domain_category})
Nombre mostrado: "{display_name}"
Asunto: {subject}
Contenido estratégico:
{strategic_content}
Adjuntos: {attachment_count}

CRITERIOS FINALES (usa el razonamiento de los ejemplos):
- PHISHING (75-78): Alertas >70 O (solicita datos sensibles + legitimidad <40)
- SOSPECHOSO (50-55): Alertas 40-70 O señales mixtas sin certeza
- SPAM (22-25): Legitimidad ≥40 + solo publicidad + NO solicita datos sensibles
- SEGURO (12-18): Alertas <40 + dominio-contenido coherente + no solicita acción sensible

FORMATO DE RESPUESTA:
1. Breve razonamiento paso a paso (2-3 líneas)
2. CLASIFICACIÓN FINAL: [SEGURO/SPAM/SOSPECHOSO/PHISHING]
"""
        
        response = await client.messages.create(
            model="claude-sonnet-4-20250514",
            max_tokens=1000,
            messages=[{"role": "user", "content": analysis_prompt}]
        )
        
        analysis_text = response.content[0].text

        # Extract classification with improved categorization
        analysis_lower = analysis_text.lower()

        # Detect if content requests sensitive information
        sensitive_keywords = ['password', 'contraseña', 'credential', 'account number', 'número de cuenta',
                            'verify', 'verificar', 'click here', 'clic aquí', 'payment', 'pago']
        has_sensitive_request = any(keyword in body_text.lower() for keyword in sensitive_keywords)

        # Look for Claude's final classification first
        if "clasificación final: phishing" in analysis_lower:
            classification = "phishing"
            category_explanation = "Intento de fraude malicioso confirmado"
            recommendations = [
                "🚨 NO hagas clic en ningún enlace de este correo",
                "🗑️ Elimina este mensaje inmediatamente",
                "📞 Reporta este intento de fraude a tu empresa/banco"
            ]
        elif "clasificación final: sospechoso" in analysis_lower:
            classification = "suspicious"
            category_explanation = "Posible phishing que requiere verificación"
            recommendations = [
                "🔍 Verifica la identidad del remitente por otro medio",
                "⚠️ No proporciones información personal hasta confirmar",
                "📞 Contacta directamente a la organización si es importante"
            ]
        elif "clasificación final: spam" in analysis_lower:
            classification = "spam"
            category_explanation = "Correo comercial no deseado pero no malicioso"
            recommendations = [
                "📧 Puedes marcar como spam o eliminar",
                "🚫 Usa la opción 'Darse de baja' si es de empresa conocida",
                "🛡️ No es peligroso, solo molesto"
            ]
        elif "clasificación final: seguro" in analysis_lower:
            classification = "safe"
            category_explanation = "Correo legítimo y confiable"
            recommendations = [
                "✅ Este correo parece legítimo y seguro",
                "👍 Puedes proceder con normalidad",
                "🛡️ Mantente siempre alerta con futuros correos"
            ]
        else:
            # Improved fallback based on security_score
            if security_score > 70:
                classification = "phishing"
                category_explanation = "Alertas de seguridad críticas detectadas"
                recommendations = [
                    "🚨 NO hagas clic en ningún enlace",
                    "🗑️ Elimina este mensaje",
                    "📞 Reporta este intento de fraude"
                ]
            elif security_score > 40:
                classification = "suspicious"
                category_explanation = "Alertas de seguridad moderadas"
                recommendations = [
                    "🔍 Verifica el remitente cuidadosamente",
                    "⚠️ No proporciones información personal",
                    "📞 Contacta directamente si es importante"
                ]
            elif commercial_analysis['legitimacy_score'] >= 40 and not has_sensitive_request:
                classification = "spam"
                category_explanation = "Email comercial sin señales maliciosas"
                recommendations = [
                    "📧 Marca como spam",
                    "🚫 Darse de baja si es legítimo",
                    "🛡️ No es peligroso, solo publicidad"
                ]
            else:
                classification = "suspicious"
                category_explanation = "Clasificación conservadora por precaución"
                recommendations = [
                    "🔍 Verifica el remitente",
                    "⚠️ Mantén precaución",
                    "📞 Contacta directamente si es necesario"
                ]

        # Calculate final adjusted risk score
        risk_score = calculate_final_risk_score(
            security_score,
            commercial_analysis['legitimacy_score'],
            classification,
            has_sensitive_request
        )
            
        return EmlAnalysisResponse(
            classification=classification,
            risk_score=risk_score,
            analysis=analysis_text,
            recommendations=recommendations,
            category_explanation=category_explanation,
            technical_details={
                "ai_model": "claude-sonnet-4-enhanced",
                "sender_domain": sender_domain,
                "domain_category": domain_category,
                "security_score": security_score,
                "commercial_legitimacy": commercial_analysis['legitimacy_score'],
                "has_sensitive_request": has_sensitive_request,
                "typosquatting_alerts": typosquatting_analysis,
                "spoofing_analysis": spoofing_analysis,
                "commercial_indicators": commercial_analysis['indicators'],
                "file_size": len(content),
                "sender": sender,
                "subject": subject,
                "attachments": attachment_count,
                "analysis_time": int(time.time())
            }
        )
        
    except Exception as e:
        return EmlAnalysisResponse(
            classification="error",
            risk_score=50,
            analysis=f"Error procesando archivo: {str(e)[:100]}",
            recommendations=["Verificar archivo EML", "Contactar soporte si persiste"],
            technical_details={"error": str(e)[:200], "status": "processing_failed"}
        )

# Startup event for logging
@app.on_event("startup")
async def startup_event():
    """Log startup information."""
    print("🚀 Simple Test API starting up...")
    print(f"Environment: {os.getenv('ENVIRONMENT', 'not-set')}")
    print(f"Port: {os.getenv('PORT', '8000')}")
    print("✅ Startup complete!")

# This section is for development only
if __name__ == "__main__":
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8000"))
    
    print(f"🚀 Starting Simple Test API on {host}:{port}")
    print(f"Environment: {os.getenv('ENVIRONMENT', 'not-set')}")
    print(f"Docs available at: http://{host}:{port}/docs")
    
    uvicorn.run(
        "src.simple_app:app",
        host=host,
        port=port,
        log_level="info",
        reload=False
    )