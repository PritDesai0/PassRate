import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(__dirname));

// Email breach proxy route
app.get('/api/breach/email', async (req, res) => {
  const email = (req.query.email || '').trim().toLowerCase();
  if (!email || !email.includes('@')) {
    return res.status(400).json({ error: 'Valid email parameter required' });
  }

  const hibpKey = process.env.HIBP_API_KEY;

  if (hibpKey) {
    try {
      const response = await fetch(
        `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`,
        {
          headers: {
            'hibp-api-key': hibpKey,
            'user-agent': 'PassRate-Security-Platform'
          }
        }
      );

      if (response.status === 200) {
        const raw = await response.json();
        const breaches = raw.map(b => {
          const dataItems = b.DataClasses || [];
          const hasPassword = dataItems.some(d => d.toLowerCase().includes('password'));
          const hasFinancial = dataItems.some(d => d.toLowerCase().includes('credit') || d.toLowerCase().includes('bank') || d.toLowerCase().includes('payment'));
          return {
            name: b.Title || b.Name,
            domain: b.Domain || '',
            date: b.BreachDate ? b.BreachDate.substring(0, 4) : 'Unknown',
            records: b.PwnCount || 0,
            description: b.Description || '',
            logo: b.LogoPath || '',
            exposedData: dataItems,
            passwordRisk: hasPassword ? 'easytocrack' : 'unknown',
            riskLevel: hasPassword ? 'High Risk' : 'Moderate Risk',
            hasPassword,
            hasFinancial
          };
        });
        return res.json({ email, count: breaches.length, breaches, source: 'HIBP' });
      } else if (response.status === 404) {
        return res.json({ email, count: 0, breaches: [], source: 'HIBP' });
      }
    } catch (err) {
      console.warn('HIBP Proxy lookup error:', err.message);
    }
  }

  // Fallback to XposedOrNot API
  try {
    const response = await fetch(
      `https://api.xposedornot.com/v1/breach-analytics?email=${encodeURIComponent(email)}`
    );

    if (response.ok) {
      const data = await response.json();
      if (data && data.ExposedBreaches && data.ExposedBreaches.breaches_details) {
        const list = data.ExposedBreaches.breaches_details;
        const breaches = list.map(b => {
          const dataItems = (b.xposed_data || '').split(';').map(x => x.trim()).filter(Boolean);
          const hasPassword = dataItems.some(d => d.toLowerCase().includes('password'));
          const hasFinancial = dataItems.some(d => d.toLowerCase().includes('credit') || d.toLowerCase().includes('bank') || d.toLowerCase().includes('payment'));
          return {
            name: b.breach || 'Unknown Breach',
            domain: b.domain || '',
            date: b.xposed_date || 'Unknown',
            records: b.xposed_records || 0,
            description: b.details || '',
            logo: b.logo || '',
            exposedData: dataItems,
            passwordRisk: b.password_risk || 'unknown',
            riskLevel: (b.password_risk === 'plaintext' || hasFinancial) ? 'High Risk' : 'Moderate Risk',
            hasPassword,
            hasFinancial
          };
        });
        return res.json({ email, count: breaches.length, breaches, source: 'XposedOrNot' });
      } else {
        return res.json({ email, count: 0, breaches: [], source: 'XposedOrNot' });
      }
    }
  } catch (err) {
    console.error('XposedOrNot proxy error:', err.message);
  }

  return res.status(502).json({ error: 'Upstream breach API service unavailable' });
});

app.listen(PORT, () => {
  console.log(`PassRate Security Platform running on http://localhost:${PORT}`);
});
