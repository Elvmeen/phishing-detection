const form=document.getElementById('check-form');
const input=document.getElementById('url-input');
const button=document.getElementById('check-button');
const result=document.getElementById('result');

function escapeHtml(value){return String(value).replace(/[&<>"']/g,char=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));}

form.addEventListener('submit',async event=>{
  event.preventDefault();
  const url=input.value.trim();
  if(!url)return;
  button.disabled=true;
  button.innerHTML='Checking…';
  result.classList.remove('hidden');
  result.innerHTML='<p class="confidence">Extracting URL features and running the classifier…</p>';
  try{
    const response=await fetch('/api/analyze',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url})});
    const data=await response.json();
    if(!response.ok)throw new Error(data.error||'Unable to analyse this URL.');
    const isBad=data.label===1;
    result.innerHTML=`<div class="result-top"><div class="result-label">${isBad?'Potential phishing detected':'No strong phishing pattern detected'}</div><span class="status ${isBad?'bad':''}">${isBad?'HIGHER RISK':'LOWER RISK'}</span></div>
      <div class="confidence">Model confidence: <strong>${data.confidence}%</strong> · ${escapeHtml(data.prediction)}</div>
      <div class="signals-title">INSPECTION SIGNALS</div><ul class="signals">${data.signals.map(item=>`<li>${escapeHtml(item)}</li>`).join('')}</ul>
      <p class="warning">${escapeHtml(data.warning)}</p>`;
  }catch(error){result.innerHTML=`<p class="error">${escapeHtml(error.message)}</p>`;}
  finally{button.disabled=false;button.innerHTML='Analyse URL <span>→</span>';}
});
