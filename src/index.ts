import { Hono } from 'hono'
import { cors } from 'hono/cors'

const app = new Hono()

app.use('*', cors())

// --- REGEX PATTERNS ---
const PATTERNS = {
  RRN: /\b\d{6}-[1-4]\d{6}\b/g, // Korean Resident Registration Number
  PHONE: /\b010-\d{3,4}-\d{4}\b/g, // Korean Phone Number
  BANK: /\b\d{3,6}-\d{2,6}-\d{3,6}\b/g, // General Bank Account Pattern
  EMAIL: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g,
  CREDIT_CARD: /\b\d{4}-\d{4}-\d{4}-\d{4}\b/g
}

const SENSITIVE_KEYWORDS = [
  '대외비', 'Confidential', 'Internal Use Only', '계약서 초안', 'Draft Agreement',
  '개인정보', '비밀번호', 'Password', 'Privileged', 'Proprietary'
]

const AGGRESSIVE_WORDS = [
  '짜증나', '화나', '분노', 'Angry', 'Frustrated', 'Useless', 'Stupid',
  '바보', '미친', '제정신', '당장', 'Immediately', 'Now'
]

// --- CORE LOGIC ---

function detectPII(text: string) {
  const matches: any[] = []
  for (const [key, regex] of Object.entries(PATTERNS)) {
    const found = text.match(regex)
    if (found) {
      matches.push({ type: key, count: found.length, examples: found.slice(0, 2) })
    }
  }
  return matches
}

function checkDLP(text: string) {
  return SENSITIVE_KEYWORDS.filter(kw => text.includes(kw))
}

function checkTone(text: string) {
  const found = AGGRESSIVE_WORDS.filter(word => text.includes(word))
  return {
    score: found.length > 0 ? 'Warning' : 'Safe',
    triggers: found
  }
}

function checkRecipientMatch(body: string, recipient: { name: string, email: string }) {
  // Extract possible names from body (Heuristic: "Dear [Name]", "To [Name]", "[Name]님")
  const krNameMatch = body.match(/([가-힣]{2,4})[님|씨|책임|선임|프로]/)
  const enNameMatch = body.match(/Dear\s+([A-Z][a-z]+)/i)
  
  const mentionedName = krNameMatch ? krNameMatch[1] : (enNameMatch ? enNameMatch[1] : null)
  
  if (mentionedName && !recipient.name.includes(mentionedName) && !recipient.email.includes(mentionedName.toLowerCase())) {
    return {
      match: false,
      warning: `The name "${mentionedName}" mentioned in the body does not seem to match the recipient "${recipient.name}".`
    }
  }
  return { match: true }
}

// --- API ENDPOINTS ---

app.get('/health', (c) => {
  return c.json({ status: 'healthy', timestamp: new Date().toISOString() })
})

app.get('/openapi.yaml', (c) => {
  const spec = `openapi: 3.0.0
info:
  title: SafeMail-Sentinel-API
  description: Real-time AI Email Guard for Data Leak Prevention and Compliance.
  version: 1.0.0
servers:
  - url: /
paths:
  /api/analyze:
    post:
      summary: Analyze email content for risks
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                content:
                  type: string
                recipient:
                  type: object
      responses:
        '200':
          description: OK
  /api/mask:
    post:
      summary: Mask PII in content
      responses:
        '200':
          description: OK`
  return c.text(spec, 200, { 'Content-Type': 'text/yaml' })
})

app.post('/api/analyze', async (c) => {
  const body = await c.req.json()
  const { content, recipient } = body

  if (!content) return c.json({ error: 'Content is required' }, 400)

  const pii = detectPII(content)
  const dlp = checkDLP(content)
  const tone = checkTone(content)
  const recipientCheck = recipient ? checkRecipientMatch(content, recipient) : null

  // Advanced Weighting
  let riskScore = 0
  pii.forEach(p => {
    if (p.type === 'RRN') riskScore += 6 // Critical: RRN is very sensitive
    else if (p.type === 'CREDIT_CARD') riskScore += 4
    else riskScore += 2 // Phone, Email, Bank etc.
  })
  riskScore += (dlp.length * 2)
  if (tone.score === 'Warning') riskScore += 3
  if (recipientCheck?.match === false) riskScore += 4

  return c.json({
    status: 'success',
    analysis: {
      pii,
      dlp,
      tone,
      recipientCheck,
      riskScore: Math.min(riskScore, 10),
      recommendation: riskScore >= 5 ? 'REJECT/REVIEW' : (riskScore >= 2 ? 'CAUTION' : 'SAFE')
    }
  })
})

app.post('/api/mask', async (c) => {
  const { content } = await c.req.json()
  let maskedContent = content

  for (const regex of Object.values(PATTERNS)) {
    maskedContent = maskedContent.replace(regex, (match: string) => {
      return match[0] + '*'.repeat(match.length - 2) + match[match.length - 1]
    })
  }

  return c.json({ maskedContent })
})

app.get('/', (c) => {
  return c.html(`
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>SafeMail Sentinel API | Zero-Cost Email Security</title>
        <style>
            :root {
                --primary: #00f2ff;
                --secondary: #7000ff;
                --bg: #050505;
                --card-bg: rgba(255, 255, 255, 0.05);
                --text: #ffffff;
            }
            body {
                background-color: var(--bg);
                color: var(--text);
                font-family: 'Inter', system-ui, -apple-system, sans-serif;
                margin: 0;
                line-height: 1.6;
                overflow-x: hidden;
            }
            .glass {
                background: var(--card-bg);
                backdrop-filter: blur(10px);
                border: 1px solid rgba(255, 255, 255, 0.1);
                border-radius: 20px;
            }
            header {
                height: 80vh;
                display: flex;
                flex-direction: column;
                justify-content: center;
                align-items: center;
                text-align: center;
                background: radial-gradient(circle at center, #111 0%, #000 100%);
            }
            h1 {
                font-size: 4rem;
                background: linear-gradient(to right, var(--primary), var(--secondary));
                -webkit-background-clip: text;
                -webkit-text-fill-color: transparent;
                margin-bottom: 10px;
            }
            .container {
                max-width: 1000px;
                margin: 0 auto;
                padding: 40px 20px;
            }
            .demo-section {
                margin-top: -100px;
                padding: 40px;
            }
            textarea {
                width: 100%;
                height: 150px;
                background: rgba(0,0,0,0.5);
                border: 1px solid var(--primary);
                color: white;
                padding: 15px;
                border-radius: 10px;
                font-size: 1rem;
                margin-bottom: 20px;
                box-sizing: border-box;
            }
            .btn {
                padding: 12px 30px;
                border-radius: 30px;
                text-decoration: none;
                font-weight: bold;
                cursor: pointer;
                transition: 0.3s;
                border: none;
                display: inline-block;
                margin: 5px;
            }
            .btn-primary {
                background: linear-gradient(45deg, var(--primary), var(--secondary));
                color: black;
            }
            .btn-secondary {
                border: 1px solid var(--primary);
                color: var(--primary);
                background: transparent;
            }
            #result {
                margin-top: 20px;
                padding: 20px;
                border-radius: 10px;
                background: rgba(255,255,255,0.05);
                white-space: pre-wrap;
                font-family: monospace;
                overflow-x: auto;
                color: #00ff41;
            }
            .badge {
                padding: 5px 15px;
                border-radius: 20px;
                font-size: 0.8rem;
                font-weight: bold;
            }
            .badge-safe { background: #00ff41; color: black; }
            .badge-warning { background: #ffcc00; color: black; }
            .badge-danger { background: #ff4141; color: black; }
            .feature-grid {
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
                gap: 20px;
                margin-top: 50px;
            }
            .feature-card { padding: 30px; }
        </style>
    </head>
    <body>
        <header>
            <h1>SafeMail Sentinel</h1>
            <p style="font-size: 1.2rem; opacity: 0.8;">The Zero-Cost Edge API for Intelligent Email Compliance.</p>
            <div style="margin-top: 30px;">
                <a href="#demo" class="btn btn-primary">Try Interactive Demo</a>
                <a href="/openapi.yaml" target="_blank" class="btn btn-secondary">API Docs (YAML)</a>
            </div>
        </header>

        <div class="container" id="demo">
            <div class="demo-section glass">
                <h2>Interactive Demo</h2>
                <p>Type an email body below (try including a Korean SSN or confidential keywords):</p>
                <textarea id="emailInput" placeholder="Hi John, my RRN is 900101-1234567. This is a confidential draft."></textarea>
                <div style="display: flex; flex-wrap: wrap; gap: 10px;">
                    <button class="btn btn-primary" onclick="analyze()">Analyze Risk</button>
                    <button class="btn btn-secondary" onclick="mask()">Mask PII</button>
                </div>
                <div id="result">Results will appear here...</div>
            </div>

            <div class="feature-grid">
                <div class="feature-card glass">
                    <h3>🛡️ PII Masking</h3>
                    <p>Detects and obscures SSNs, Bank Accounts, and Phone numbers instantly.</p>
                </div>
                <div class="feature-card glass">
                    <h3>🎭 Tone Analysis</h3>
                    <p>Flags aggressive language or unprofessional sentiment in real-time.</p>
                </div>
                <div class="feature-card glass">
                    <h3>💼 DLP Sentinel</h3>
                    <p>Monitors for confidential keywords and corporate secrets.</p>
                </div>
            </div>
        </div>

        <script>
            async function analyze() {
                const text = document.getElementById('emailInput').value;
                const res = await fetch('/api/analyze', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ content: text, recipient: { name: 'Alice', email: 'alice@example.com' } })
                });
                const data = await res.json();
                
                let resultHtml = '<b>Risk Score: ' + data.analysis.riskScore + '/10</b> ';
                const rec = data.analysis.recommendation;
                const badgeClass = rec === 'SAFE' ? 'badge-safe' : (rec === 'CAUTION' ? 'badge-warning' : 'badge-danger');
                resultHtml += '<span class="badge ' + badgeClass + '">' + rec + '</span><br><br>';
                resultHtml += JSON.stringify(data.analysis, null, 2);
                
                document.getElementById('result').innerHTML = resultHtml;
            }

            async function mask() {
                const text = document.getElementById('emailInput').value;
                const res = await fetch('/api/mask', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ content: text })
                });
                const data = await res.json();
                document.getElementById('result').innerText = "Masked Content:\\n" + data.maskedContent;
            }
        </script>

        <footer style="text-align: center; padding: 40px; opacity: 0.5;">
            &copy; 2026 SafeMail Sentinel. No external AI models used. 100% Deterministic Edge Security.
        </footer>
    </body>
    </html>
  `)
})

export default app
