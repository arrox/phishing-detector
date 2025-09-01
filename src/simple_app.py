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
        
        # Check for trusted domains first
        trusted_domains = [
            "@gmail.com", "@outlook.com", "@hotmail.com", "@yahoo.com",
            "@apple.com", "@microsoft.com", "@google.com", "@amazon.com",
            "@paypal.com", "@ebay.com", "@linkedin.com", "@facebook.com",
            "@twitter.com", "@instagram.com", "@netflix.com", "@spotify.com",
            "@adobe.com", "@dropbox.com", "@salesforce.com", "@zoom.us",
            "@github.com", "@stackoverflow.com", "@reddit.com"
        ]
        
        is_trusted_domain = any(domain in sender_lower for domain in trusted_domains)
        
        # Create improved analysis prompt with spam differentiation and security alerts
        analysis_prompt = f"""
Eres un analista de ciberseguridad experto que identifica ataques de phishing usando técnicas avanzadas. Analiza este correo aplicando metodologías profesionales:

🎯 CLASIFICACIONES EXACTAS:
- SEGURO: Email legítimo sin intenciones maliciosas
- SPAM: Publicidad comercial molesta pero NO peligrosa
- SOSPECHOSO: Posible phishing que requiere verificación adicional  
- PHISHING: Definitivamente malicioso, intenta robar datos/dinero/credenciales

📧 EMAIL A ANALIZAR:
Remitente completo: {request.sender}
Dominio del remitente: {sender_domain}
Asunto: {request.subject}
Contenido: {request.email_body[:1200]}
Archivos adjuntos: {len(request.attachments)}
Dominio conocido: {'SÍ' if is_trusted_domain else 'NO'}

ALERTAS DE SEGURIDAD DETECTADAS:
Typosquatting: {'; '.join(typosquatting_analysis) if typosquatting_analysis else 'No detectado'}
Display Name Spoofing: {'DETECTADO - ' + '; '.join(spoofing_analysis['indicators']) if spoofing_analysis['spoofing_detected'] else 'No detectado'}

🔍 TÉCNICAS DE ANÁLISIS PROFESIONAL:

1. **COHERENCIA DOMINIO-CONTENIDO:**
   - ¿El dominio del remitente coincide con la organización mencionada en el email?
   - Ejemplo: Email de "Netflix" desde @netflix.com = OK | desde @gmail.com = SOSPECHOSO

2. **DETECCIÓN DE TYPOSQUATTING:**
   - ¿El dominio es similar a uno legítimo pero con variaciones?
   - Ejemplos: paypaI.com (I en lugar de l), netfl1x.com, arnazon.com

3. **DISPLAY NAME SPOOFING:**
   - ¿Hay inconsistencia entre el nombre mostrado y el email real?
   - Ejemplo: "PayPal Security" <atacante@gmail.com>

4. **ANÁLISIS DE CONTENIDO:**
   - ¿Solicita credenciales, información personal o dinero?
   - ¿Usa urgencia artificial, amenazas o presión psicológica?
   - ¿Promete ofertas irreales o premios?

5. **TÉCNICAS DE INGENIERÍA SOCIAL:**
   - ¿Crea falsa sensación de urgencia?
   - ¿Amenaza con cerrar cuentas o consecuencias?
   - ¿Pide "verificar" o "confirmar" datos?

6. **INDICADORES TÉCNICOS:**
   - ¿Los enlaces van a dominios diferentes al remitente?
   - ¿Hay archivos adjuntos sospechosos?
   - ¿El formato o idioma es inconsistente?

⚖️ PROCESO DE ANÁLISIS:
Evalúa cada técnica paso a paso y determina la coherencia general del email.

⚠️ CRITERIOS DE DECISIÓN:
- PHISHING: Incoherencia clara entre dominio y contenido + solicita datos sensibles
- SOSPECHOSO: Algunas inconsistencias pero no evidencia definitiva
- SPAM: Solo publicidad comercial sin solicitar datos personales
- SEGURO: Coherencia total entre remitente, dominio y contenido

Finaliza con: "CLASIFICACIÓN FINAL: [SEGURO/SPAM/SOSPECHOSO/PHISHING]"
"""
        
        response = await client.messages.create(
            model="claude-sonnet-4-20250514",
            max_tokens=1000,
            messages=[{"role": "user", "content": analysis_prompt}]
        )
        
        analysis_text = response.content[0].text
        
        # Extract classification with improved categorization
        analysis_lower = analysis_text.lower()
        
        # Look for Claude's final classification first
        if "clasificación final: phishing" in analysis_lower:
            classification = "phishing"
            risk_score = 78
            category_explanation = "Intento de fraude malicioso confirmado"
            recommendations = [
                "🚨 NO hagas clic en ningún enlace de este correo",
                "🗑️ Elimina este mensaje inmediatamente",
                "📞 Reporta este intento de fraude a tu empresa/banco"
            ]
        elif "clasificación final: sospechoso" in analysis_lower:
            classification = "suspicious"
            risk_score = 55
            category_explanation = "Posible phishing que requiere verificación"
            recommendations = [
                "🔍 Verifica la identidad del remitente por otro medio",
                "⚠️ No proporciones información personal hasta confirmar",
                "📞 Contacta directamente a la organización si es importante"
            ]
        elif "clasificación final: spam" in analysis_lower:
            classification = "spam"
            risk_score = 25
            category_explanation = "Correo comercial no deseado pero no malicioso"
            recommendations = [
                "📧 Puedes marcar como spam o eliminar",
                "🚫 Usa la opción 'Darse de baja' si es de empresa conocida",
                "🛡️ No es peligroso, solo molesto"
            ]
        elif "clasificación final: seguro" in analysis_lower:
            classification = "safe"
            risk_score = 12
            category_explanation = "Correo legítimo y confiable"
            recommendations = [
                "✅ Este correo parece legítimo y seguro",
                "👍 Puedes proceder con normalidad",
                "🛡️ Mantente siempre alerta con futuros correos"
            ]
        else:
            # Advanced security analysis fallback
            if any(phrase in analysis_lower for phrase in ["definitivamente malicioso", "claramente phishing", "intento de fraude", "robar credenciales", "dominio sospechoso", "typosquatting", "display name spoofing"]):
                classification = "phishing"
                risk_score = 75
                category_explanation = "Detectado como fraude por IA"
                recommendations = [
                    "🚨 NO hagas clic en ningún enlace",
                    "🗑️ Elimina este mensaje",
                    "📞 Reporta este intento de fraude"
                ]
            elif any(word in analysis_lower for word in ["solo publicidad", "marketing comercial", "promoción legítima"]):
                classification = "spam"
                risk_score = 22
                category_explanation = "Correo comercial identificado"
                recommendations = [
                    "📧 Marca como spam",
                    "🚫 Darse de baja si es legítimo",
                    "🛡️ No es peligroso"
                ]
            else:
                classification = "suspicious"
                risk_score = 50
                category_explanation = "Requiere verificación adicional"
                recommendations = [
                    "🔍 Verifica el remitente",
                    "⚠️ No proporciones información",
                    "📞 Contacta directamente si es necesario"
                ]
            
        return EmlAnalysisResponse(
            classification=classification,
            risk_score=risk_score,
            analysis=analysis_text,
            recommendations=recommendations,
            category_explanation=category_explanation,
            technical_details={
                "ai_model": "claude-security-analyst",
                "sender_domain": sender_domain,
                "typosquatting_alerts": typosquatting_analysis,
                "spoofing_analysis": spoofing_analysis,
                "sender_domain": sender_domain,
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
        
        # Extract display name if present
        display_name_match = re.match(r'([^<]+)<', sender)
        display_name = display_name_match.group(1).strip() if display_name_match else ""
        
        analysis_prompt = f"""
Eres un analista de ciberseguridad experto que identifica ataques de phishing usando técnicas avanzadas de análisis. Analiza este email aplicando metodologías profesionales:

🎯 CLASIFICACIONES EXACTAS:
- SEGURO: Email legítimo sin intenciones maliciosas
- SPAM: Publicidad comercial molesta pero NO peligrosa
- SOSPECHOSO: Posible phishing que requiere verificación adicional
- PHISHING: Definitivamente malicioso, intenta robar datos/dinero/credenciales

📧 EMAIL A ANALIZAR:
Remitente completo: {sender}
Dominio del remitente: {sender_domain}
Nombre mostrado: "{display_name}"
Asunto: {subject}
Contenido: {body_text[:1200]}
Archivos adjuntos: {attachment_count}

ALERTAS DE SEGURIDAD DETECTADAS:
Typosquatting: {'; '.join(typosquatting_analysis) if typosquatting_analysis else 'No detectado'}
Display Name Spoofing: {'DETECTADO - ' + '; '.join(spoofing_analysis['indicators']) if spoofing_analysis['spoofing_detected'] else 'No detectado'}

🔍 TÉCNICAS DE ANÁLISIS PROFESIONAL:

1. **COHERENCIA DOMINIO-CONTENIDO:**
   - ¿El dominio del remitente coincide con la organización mencionada en el email?
   - Ejemplo: Email de "Netflix" desde @netflix.com = OK | desde @gmail.com = SOSPECHOSO

2. **DETECCIÓN DE TYPOSQUATTING:**
   - ¿El dominio es similar a uno legítimo pero con variaciones?
   - Ejemplos: paypaI.com (I en lugar de l), netfl1x.com, arnazon.com

3. **DISPLAY NAME SPOOFING:**
   - ¿Hay inconsistencia entre el nombre mostrado y el email real?
   - Ejemplo: "PayPal Security" <atacante@gmail.com>

4. **ANÁLISIS DE CONTENIDO:**
   - ¿Solicita credenciales, información personal o dinero?
   - ¿Usa urgencia artificial, amenazas o presión psicológica?
   - ¿Promete ofertas irreales o premios?

5. **TÉCNICAS DE INGENIERÍA SOCIAL:**
   - ¿Crea falsa sensación de urgencia?
   - ¿Amenaza con cerrar cuentas o consecuencias?
   - ¿Pide "verificar" o "confirmar" datos?

6. **INDICADORES TÉCNICOS:**
   - ¿Los enlaces van a dominios diferentes al remitente?
   - ¿Hay archivos adjuntos sospechosos?
   - ¿El formato o idioma es inconsistente?

⚖️ PROCESO DE ANÁLISIS:
Evalúa cada técnica paso a paso y determina la coherencia general del email.

⚠️ CRITERIOS DE DECISIÓN:
- PHISHING: Incoherencia clara entre dominio y contenido + solicita datos sensibles
- SOSPECHOSO: Algunas inconsistencias pero no evidencia definitiva
- SPAM: Solo publicidad comercial sin solicitar datos personales
- SEGURO: Coherencia total entre remitente, dominio y contenido

Finaliza con: "CLASIFICACIÓN FINAL: [SEGURO/SPAM/SOSPECHOSO/PHISHING]"
"""
        
        response = await client.messages.create(
            model="claude-sonnet-4-20250514",
            max_tokens=1000,
            messages=[{"role": "user", "content": analysis_prompt}]
        )
        
        analysis_text = response.content[0].text
        
        # Extract classification from Claude's final conclusion
        analysis_lower = analysis_text.lower()
        
        # Look for final classification
        if "clasificación final: phishing" in analysis_lower:
            classification = "phishing"
            risk_score = 78
            category_explanation = "Intento de fraude malicioso confirmado"
            recommendations = [
                "🚨 NO hagas clic en ningún enlace de este correo",
                "🗑️ Elimina este mensaje inmediatamente",
                "📞 Reporta este intento de fraude"
            ]
        elif "clasificación final: sospechoso" in analysis_lower:
            classification = "suspicious"
            risk_score = 55
            category_explanation = "Posible phishing que requiere verificación"
            recommendations = [
                "🔍 Verifica la identidad del remitente por otro medio",
                "⚠️ No proporciones información personal hasta confirmar",
                "📞 Contacta directamente a la organización si es importante"
            ]
        elif "clasificación final: spam" in analysis_lower:
            classification = "spam"
            risk_score = 25
            category_explanation = "Correo comercial no deseado pero no malicioso"
            recommendations = [
                "📧 Puedes marcar como spam o eliminar",
                "🚫 Usa la opción 'Darse de baja' si es de empresa conocida",
                "🛡️ No es peligroso, solo molesto"
            ]
        elif "clasificación final: seguro" in analysis_lower:
            classification = "safe"
            risk_score = 12
            category_explanation = "Correo legítimo y confiable"
            recommendations = [
                "✅ Este correo parece legítimo y seguro",
                "👍 Puedes proceder con normalidad",
                "🛡️ Mantente siempre alerta con futuros correos"
            ]
        else:
            # Advanced security analysis fallback
            if any(phrase in analysis_lower for phrase in ["definitivamente malicioso", "claramente phishing", "intento de fraude", "robar credenciales", "dominio sospechoso", "typosquatting", "display name spoofing"]):
                classification = "phishing"
                risk_score = 75
                category_explanation = "Detectado como fraude por IA"
                recommendations = [
                    "🚨 NO hagas clic en ningún enlace",
                    "🗑️ Elimina este mensaje",
                    "📞 Reporta este intento de fraude"
                ]
            elif any(word in analysis_lower for word in ["solo publicidad", "marketing comercial", "promoción legítima"]):
                classification = "spam"
                risk_score = 22
                category_explanation = "Correo comercial identificado"
                recommendations = [
                    "📧 Marca como spam",
                    "🚫 Darse de baja si es legítimo",
                    "🛡️ No es peligroso"
                ]
            else:
                # Conservative default
                classification = "suspicious"
                risk_score = 50
                category_explanation = "Requiere verificación adicional"
                recommendations = [
                    "🔍 Verifica el remitente",
                    "⚠️ No proporciones información",
                    "📞 Contacta directamente si es necesario"
                ]
            
        return EmlAnalysisResponse(
            classification=classification,
            risk_score=risk_score,
            analysis=analysis_text,
            recommendations=recommendations,
            category_explanation=category_explanation,
            technical_details={
                "ai_model": "claude-security-analyst",
                "sender_domain": sender_domain,
                "typosquatting_alerts": typosquatting_analysis,
                "spoofing_analysis": spoofing_analysis,
                "sender_domain": sender_domain,
                "file_size": len(content),
                "sender": sender,
                "subject": subject,
                "attachments": attachment_count,
                "sender_domain": sender_domain,
                "typosquatting_alerts": typosquatting_analysis,
                "spoofing_analysis": spoofing_analysis,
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