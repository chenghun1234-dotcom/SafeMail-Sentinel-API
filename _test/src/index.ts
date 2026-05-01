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

app.post('/api/analyze', async (c) => {
  const body = await c.req.json()
  const { content, recipient } = body

  if (!content) return c.json({ error: 'Content is required' }, 400)

  const pii = detectPII(content)
  const dlp = checkDLP(content)
  const tone = checkTone(content)
  const recipientCheck = recipient ? checkRecipientMatch(content, recipient) : null

  const riskScore = (pii.length * 2) + (dlp.length * 1.5) + (tone.score === 'Warning' ? 2 : 0) + (recipientCheck?.match === false ? 3 : 0)

  return c.json({
    status: 'success',
    analysis: {
      pii,
      dlp,
      tone,
      recipientCheck,
      riskScore: Math.min(riskScore, 10),
      recommendation: riskScore > 5 ? 'REJECT/REVIEW' : (riskScore > 2 ? 'CAUTION' : 'SAFE')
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
                height: 100vh;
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
            .feature-grid {
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
                gap: 20px;
                margin-top: 50px;
            }
            .feature-card {
                padding: 30px;
                transition: transform 0.3s ease;
            }
            .feature-card:hover {
                transform: translateY(-10px);
                border-color: var(--primary);
            }
            .hero-btns {
                margin-top: 30px;
            }
            .btn {
                padding: 12px 30px;
                border-radius: 30px;
                text-decoration: none;
                font-weight: bold;
                margin: 0 10px;
                transition: 0.3s;
            }
            .btn-primary {
                background: linear-gradient(45deg, var(--primary), var(--secondary));
                color: black;
            }
            .btn-secondary {
                border: 1px solid var(--primary);
                color: var(--primary);
            }
            .code-block {
                background: #111;
                padding: 20px;
                border-radius: 10px;
                font-family: monospace;
                color: #00ff41;
                margin-top: 20px;
            }
        </style>
    </head>
    <body>
        <header>
            <h1>SafeMail Sentinel</h1>
            <p style="font-size: 1.2rem; opacity: 0.8;">The Zero-Cost Edge API for Intelligent Email Compliance.</p>
            <div class="hero-btns">
                <a href="#features" class="btn btn-primary">Explore Features</a>
                <a href="/api/analyze" class="btn btn-secondary">API Docs</a>
            </div>
        </header>

        <div class="container" id="features">
            <div class="feature-grid">
                <div class="feature-card glass">
                    <h3>🛡️ PII Auto-Detection</h3>
                    <p>Real-time detection of SSNs, Bank Accounts, and Phone numbers using high-performance regex patterns optimized for edge execution.</p>
                </div>
                <div class="feature-card glass">
                    <h3>🎯 Recipient Context Match</h3>
                    <p>Prevents "Wrong Recipient" errors by cross-referencing names mentioned in the body with email metadata.</p>
                </div>
                <div class="feature-card glass">
                    <h3>💼 DLP Sentinel</h3>
                    <p>Monitors for confidential keywords and corporate secrets before they leave your internal network.</p>
                </div>
                <div class="feature-card glass">
                    <h3>🎭 AI Tone Guard</h3>
                    <p>Detects aggressive or inappropriate sentiment in professional communication to protect company reputation.</p>
                </div>
            </div>

            <div style="margin-top: 80px; text-align: center;">
                <h2>RapidAPI Ready Implementation</h2>
                <div class="code-block" style="text-align: left;">
                    POST /api/analyze<br>
                    {<br>
                    &nbsp;&nbsp;"content": "Hi John, attached is the confidential contract...",<br>
                    &nbsp;&nbsp;"recipient": { "name": "Alice", "email": "alice@company.com" }<br>
                    }
                </div>
            </div>
        </div>

        <footer style="text-align: center; padding: 40px; opacity: 0.5;">
            &copy; 2026 SafeMail Sentinel. Built with Cloudflare Workers.
        </footer>
    </body>
    </html>
  `)
})

export default app
