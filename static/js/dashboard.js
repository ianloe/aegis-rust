document.addEventListener('DOMContentLoaded', () => {
  const btn = document.getElementById('generateInsightBtn');
  if (!btn) return;
  btn.addEventListener('click', async () => {
    const box = document.getElementById('insightBox');
    box.textContent = 'Generating executive briefing...';
    const res = await fetch('/api/ai/insights', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scope: 'EXECUTIVE' }),
    });
    const data = await res.json();
    box.textContent = res.ok ? data.insight : (data.error || 'AI provider not configured.');
  });
});
