/* ─────────────────────────────────────────────────────────────────────────
   TIINDA, Publicités du tableau de bord client
   ─────────────────────────────────────────────────────────────────────────
   Branché depuis server.js par :  require('./pubs')(app, { db, requireAdmin, rateLimit, clientIp })

   Client (public)
     GET  /pub              une publicité active, tirée au hasard (ou { ok:true, pub:null })
     GET  /pub/clic/:id     compte le clic puis redirige vers le lien de la pub

   Administration (session admin : mot de passe + Google Authenticator)
     GET  /pubs/admin                 page de gestion
     GET  /admin/pubs                 liste
     POST /admin/pubs/save            créer ou modifier
     POST /admin/pubs/toggle          activer / mettre en pause
     POST /admin/pubs/delete          supprimer

   Table Supabase « pubs » (SQL fourni à part, fichier pubs.sql).
   Ne touche à aucune route existante.
   ───────────────────────────────────────────────────────────────────────── */

const fs = require('fs');
const path = require('path');

let LOGO = '';
try {
  const src = fs.readFileSync(path.join(__dirname, 'partenaire-pages.js'), 'utf8');
  LOGO = (src.match(/LOGO_BLANC = '([^']+)'/) || [])[1] || '';
} catch (e) { LOGO = ''; }

module.exports = function brancherPubs(app, o) {
  const { db, requireAdmin, rateLimit, clientIp } = o;

  const txt = (v, max) => { const s = String(v == null ? '' : v).trim().slice(0, max); return s || null; };
  const lienOk = (u) => /^https?:\/\/[^\s"'<>]+\.[^\s"'<>]+$/i.test(String(u || '').trim());
  const jour = (v) => (/^\d{4}-\d{2}-\d{2}$/.test(String(v || '')) ? v : null);
  const aujourdhui = () => new Intl.DateTimeFormat('en-CA', { timeZone: 'Europe/Paris' }).format(new Date());

  /* Petit cache : la page client appelle /pub à chaque ouverture du tableau de bord. */
  let cache = { at: 0, liste: [] };
  const viderCache = () => { cache = { at: 0, liste: [] }; };

  async function pubsActives() {
    if (cache.liste && Date.now() - cache.at < 60000) return cache.liste;
    const j = aujourdhui();
    const { data, error } = await db.from('pubs').select('id, partenaire, visuel, visuel_sous, image_url, titre, texte, bouton, lien, debut, fin, poids')
      .eq('actif', true);
    if (error) throw error;
    const liste = (data || []).filter((p) => (!p.debut || p.debut <= j) && (!p.fin || p.fin >= j) && lienOk(p.lien));
    cache = { at: Date.now(), liste };
    return liste;
  }

  /* ── Client : une pub au hasard (pondérée par « poids ») ─────────────── */
  app.get('/pub', async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
      if (!db) return res.json({ ok: true, pub: null });
      const liste = await pubsActives();
      if (!liste.length) return res.json({ ok: true, pub: null });
      const total = liste.reduce((s, p) => s + Math.max(1, Number(p.poids) || 1), 0);
      let r = Math.random() * total, choix = liste[0];
      for (const p of liste) { r -= Math.max(1, Number(p.poids) || 1); if (r <= 0) { choix = p; break; } }
      db.rpc('pub_vue', { pid: choix.id }).then(() => {}, () => {});
      res.json({ ok: true, pub: {
        id: choix.id, visuel: choix.visuel || choix.partenaire, visuel_sous: choix.visuel_sous,
        image: choix.image_url, titre: choix.titre, texte: choix.texte, bouton: choix.bouton || 'Découvrir',
      } });
    } catch (e) {
      console.error('pub:', e.message);
      res.json({ ok: true, pub: null });
    }
  });

  app.get('/pub/clic/:id', async (req, res) => {
    try {
      const id = parseInt(req.params.id, 10);
      if (!db || !(id > 0)) return res.redirect(302, 'https://tiinda.com');
      const { data } = await db.from('pubs').select('lien').eq('id', id).maybeSingle();
      if (!data || !lienOk(data.lien)) return res.redirect(302, 'https://tiinda.com');
      if (rateLimit('pubclic:' + clientIp(req) + ':' + id, 3, 3600000)) db.rpc('pub_clic', { pid: id }).then(() => {}, () => {});
      res.redirect(302, String(data.lien).trim());
    } catch (e) { res.redirect(302, 'https://tiinda.com'); }
  });

  /* ── Administration ──────────────────────────────────────────────────── */
  app.get('/admin/pubs', requireAdmin, async (req, res) => {
    try {
      if (!db) return res.json({ ok: false, error: 'no_db' });
      const { data, error } = await db.from('pubs').select('*').order('created_at', { ascending: false });
      if (error) return res.json({ ok: false, error: error.message });
      res.json({ ok: true, pubs: data || [], aujourdhui: aujourdhui() });
    } catch (e) { res.status(500).json({ ok: false, error: 'server_error' }); }
  });

  app.post('/admin/pubs/save', requireAdmin, async (req, res) => {
    try {
      if (!db) return res.json({ ok: false, error: 'no_db' });
      const b = req.body || {};
      const row = {
        partenaire: txt(b.partenaire, 80),
        visuel: txt(b.visuel, 40),
        visuel_sous: txt(b.visuel_sous, 40),
        image_url: txt(b.image_url, 600),
        titre: txt(b.titre, 90),
        texte: txt(b.texte, 200),
        bouton: txt(b.bouton, 24),
        lien: txt(b.lien, 600),
        debut: jour(b.debut),
        fin: jour(b.fin),
        poids: Math.min(Math.max(parseInt(b.poids, 10) || 1, 1), 10),
        prix_fcfa: b.prix_fcfa === '' || b.prix_fcfa == null ? null : Math.max(0, parseInt(b.prix_fcfa, 10) || 0),
        payant: b.payant === true || b.payant === 'true',
      };
      if (!row.partenaire) return res.json({ ok: false, error: 'Nom du partenaire obligatoire.' });
      if (!row.titre) return res.json({ ok: false, error: 'Titre obligatoire.' });
      if (!lienOk(row.lien)) return res.json({ ok: false, error: 'Lien invalide : il doit commencer par https://' });
      if (row.image_url && !/^https:\/\/\S+$/i.test(row.image_url)) return res.json({ ok: false, error: 'Lien de l\'image invalide : il doit commencer par https://' });
      if (row.debut && row.fin && row.fin < row.debut) return res.json({ ok: false, error: 'La date de fin est avant la date de début.' });
      let r;
      if (b.id) r = await db.from('pubs').update(row).eq('id', b.id).select().single();
      else r = await db.from('pubs').insert(Object.assign(row, { actif: true })).select().single();
      if (r.error) return res.json({ ok: false, error: r.error.message });
      viderCache();
      res.json({ ok: true, pub: r.data });
    } catch (e) { res.status(500).json({ ok: false, error: 'server_error' }); }
  });

  app.post('/admin/pubs/toggle', requireAdmin, async (req, res) => {
    try {
      const { data: cur } = await db.from('pubs').select('actif').eq('id', req.body.id).maybeSingle();
      if (!cur) return res.json({ ok: false, error: 'Publicité introuvable.' });
      const { error } = await db.from('pubs').update({ actif: !cur.actif }).eq('id', req.body.id);
      if (error) return res.json({ ok: false, error: error.message });
      viderCache();
      res.json({ ok: true, actif: !cur.actif });
    } catch (e) { res.status(500).json({ ok: false, error: 'server_error' }); }
  });

  app.post('/admin/pubs/delete', requireAdmin, async (req, res) => {
    try {
      const { error } = await db.from('pubs').delete().eq('id', req.body.id);
      if (error) return res.json({ ok: false, error: error.message });
      viderCache();
      res.json({ ok: true });
    } catch (e) { res.status(500).json({ ok: false, error: 'server_error' }); }
  });

  app.get('/pubs/admin', (req, res) => {
    res.set('Content-Type', 'text/html; charset=utf-8');
    res.set('X-Frame-Options', 'DENY');
    res.set('Referrer-Policy', 'no-referrer');
    res.set('Cache-Control', 'no-store');
    res.send(PAGE.replace('__LOGO__', LOGO));
  });
};

const PAGE = `<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow">
<title>Tiinda · Publicités</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#111;background:#f4f5f7;font-size:15px;line-height:1.45}
header{background:#014EF9;color:#fff}.hd{max-width:1080px;margin:0 auto;padding:14px 20px;display:flex;justify-content:space-between;align-items:center}.hd img{height:30px;display:block}
main{max-width:1080px;margin:0 auto;padding:20px}.carte{background:#fff;border:1px solid #dcdfe4;border-radius:12px;padding:22px;margin-bottom:14px}
.etroit{max-width:420px;margin:24px auto}h1{font-size:21px;margin:0 0 6px}h2{font-size:16px;margin:0 0 4px}.sous{color:#5b6270;font-size:14px;margin:0 0 16px}
label{display:block;font-size:13px;color:#5b6270;margin:12px 0 4px}input,textarea,select{width:100%;padding:10px 12px;border:1px solid #c5cad3;border-radius:8px;font-size:15px;font-family:inherit;color:#111;background:#fff}
textarea{resize:vertical;min-height:60px}.btn{background:#014EF9;color:#fff;border:0;border-radius:8px;padding:12px 18px;font-size:15px;font-weight:600;cursor:pointer}
.btn2{background:#fff;color:#014EF9;border:1px solid #014EF9;border-radius:8px;padding:7px 12px;font-size:14px;font-weight:600;cursor:pointer}
.lien-rouge{background:none;border:0;color:#b3261e;font-size:14px;cursor:pointer;padding:7px 4px}
.err{color:#b3261e;font-size:14px;margin-top:10px;min-height:1em}.ok{color:#111;font-size:14px;margin-top:10px}
.g2{display:grid;grid-template-columns:1fr 1fr;gap:0 16px}.g4{display:grid;grid-template-columns:repeat(4,1fr);gap:0 16px}
.cache{display:none!important}.barre{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:14px}
.tete{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:flex-start}.gris{color:#6b7280;font-size:13.5px}
.actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.chiffres{display:flex;gap:22px;margin-top:10px;font-size:13.5px;color:#5b6270}.chiffres b{color:#111;font-size:16px}
.etat{font-size:13px;font-weight:700}.ask{margin-top:10px;font-size:14px}.ask input{width:150px;display:inline-block;margin:0 6px;padding:7px 10px}
/* aperçu identique à la bannière client */
.pub{position:relative;display:flex;align-items:stretch;background:#fff;border:1px solid #E6E9F2;border-radius:16px;overflow:hidden;color:#0B1226;margin-top:12px}
.pub .v{flex:none;width:210px;min-height:104px;background:#0B1226 center/cover no-repeat;color:#FFC233;display:flex;flex-direction:column;justify-content:center;padding:18px 20px;font-weight:800;font-size:22px;line-height:1.1}
.pub .v small{display:block;color:#fff;opacity:.7;font-size:12px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;margin-top:8px}
.pub .x{flex:1;padding:18px 22px;display:flex;flex-direction:column;justify-content:center;gap:4px}.pub .t{font-weight:800;font-size:16px}.pub .s{font-size:13.5px;color:#6B7390}
.pub .c{align-self:center;margin:14px 22px 0 0;border:1.5px solid #0B1226;border-radius:10px;padding:10px 16px;font-weight:700;font-size:13.5px;white-space:nowrap}
.pub .l{position:absolute;top:8px;right:12px;font-size:10.5px;color:#6B7390;letter-spacing:.06em;text-transform:uppercase}
@media(max-width:720px){main{padding:14px}.g2,.g4{grid-template-columns:1fr}.pub{flex-direction:column}.pub .v{width:auto}.pub .c{align-self:stretch;margin:0 22px 18px;text-align:center}}
</style></head><body>
<header><div class="hd"><img src="__LOGO__" alt="Tiinda"><div>Publicités · administration</div></div></header>
<main>
<section id="e-log" class="carte etroit">
  <h1>Administration</h1><p class="sous">Mot de passe admin et code Google Authenticator.</p>
  <label for="ad-mdp">Mot de passe</label><input id="ad-mdp" type="password" autocomplete="current-password">
  <label for="ad-code">Code à 6 chiffres</label><input id="ad-code" inputmode="numeric" maxlength="6" placeholder="000000">
  <div class="err" id="ad-err"></div><button class="btn" id="ad-ok" style="width:100%;margin-top:14px">Se connecter</button>
</section>
<section id="e-liste" class="cache">
  <div class="barre"><h1 style="margin:0">Publicités du tableau de bord</h1><button class="btn" id="nouv">Nouvelle publicité</button></div>
  <p class="sous">La bannière s'affiche sous le bandeau « Bonjour » de l'espace client. S'il y a plusieurs publicités actives, une est tirée au hasard à chaque visite. Sans publicité active, rien ne s'affiche.</p>
  <div id="form" class="carte cache">
    <h2 id="f-titre">Nouvelle publicité</h2>
    <div class="g2">
      <div><label>Partenaire (pour toi)</label><input id="f-partenaire" placeholder="Supérette 5 Chemins"></div>
      <div><label>Lien du bouton</label><input id="f-lien" placeholder="https://..."></div>
      <div><label>Texte du bloc noir (si pas d'image)</label><input id="f-visuel" maxlength="40" placeholder="Supérette 5 Chemins"></div>
      <div><label>Petite ligne sous ce texte</label><input id="f-visuel_sous" maxlength="40" placeholder="Bacongo · Brazzaville"></div>
    </div>
    <label>Image (facultatif) : lien https de l'image, par exemple un fichier de Shopify (Contenu, puis Fichiers)</label><input id="f-image_url" placeholder="https://cdn.shopify.com/...">
    <label>Titre</label><input id="f-titre-pub" maxlength="90">
    <label>Texte</label><textarea id="f-texte" maxlength="200"></textarea>
    <div class="g4">
      <div><label>Bouton</label><input id="f-bouton" maxlength="24" placeholder="Découvrir"></div>
      <div><label>Début (facultatif)</label><input id="f-debut" type="date"></div>
      <div><label>Fin (facultatif)</label><input id="f-fin" type="date"></div>
      <div><label>Fréquence (1 à 10)</label><input id="f-poids" type="number" min="1" max="10" value="1"></div>
      <div><label>Type</label><select id="f-payant"><option value="false">Mon activité</option><option value="true">Partenaire payant</option></select></div>
      <div><label>Prix payé (FCFA)</label><input id="f-prix_fcfa" inputmode="numeric"></div>
    </div>
    <p class="gris" style="margin:14px 0 0">Aperçu :</p><div id="apercu"></div>
    <div class="err" id="f-err"></div>
    <div class="actions" style="margin-top:12px"><button class="btn" id="f-ok">Enregistrer</button><button class="btn2" id="f-annule">Annuler</button></div>
  </div>
  <div id="liste"></div>
</section>
</main>
<script>
(function(){
  var $=function(i){return document.getElementById(i);};
  var SES=null;try{SES=sessionStorage.getItem('adm_session');}catch(e){}
  var EDIT=null,DATA=[],AUJ='';
  function el(t,x,c){var e=document.createElement(t);if(x!=null)e.textContent=x;if(c)e.className=c;return e;}
  function montrer(id){['e-log','e-liste'].forEach(function(e){$(e).classList.toggle('cache',e!==id);});}
  function api(p,b){var o={method:b?'POST':'GET',headers:{'Content-Type':'application/json'}};if(SES)o.headers['x-admin-session']=SES;if(b)o.body=JSON.stringify(b);
    return fetch(p,o).then(function(r){return r.json().catch(function(){return{ok:false};});}).catch(function(){return{ok:false,error:'reseau'};});}
  function dFr(s){if(!s)return'';var p=String(s).slice(0,10).split('-');return p[2]+'/'+p[1]+'/'+p[0];}
  function fcfa(n){return Math.round(Number(n||0)).toLocaleString('fr-FR').replace(/\\u202f|\\u00a0/g,' ')+' FCFA';}
  function banniere(p){
    var a=el('div',null,'pub');a.appendChild(el('span','Publicité','l'));
    var v=el('div',null,'v');
    if(p.image_url){v.style.backgroundImage='url("'+p.image_url.replace(/"/g,'')+'")';v.style.minHeight='110px';}
    else{v.appendChild(document.createTextNode(p.visuel||p.partenaire||''));if(p.visuel_sous)v.appendChild(el('small',p.visuel_sous));}
    a.appendChild(v);var x=el('div',null,'x');x.appendChild(el('div',p.titre||'Titre','t'));if(p.texte)x.appendChild(el('div',p.texte,'s'));a.appendChild(x);
    a.appendChild(el('span',p.bouton||'Découvrir','c'));return a;}
  var CH=['partenaire','lien','visuel','visuel_sous','image_url','texte','bouton','debut','fin','poids','payant','prix_fcfa'];
  function lireForm(){var o={};CH.forEach(function(k){o[k]=$('f-'+k).value.trim();});o.titre=$('f-titre-pub').value.trim();return o;}
  function majApercu(){var b=$('apercu');b.innerHTML='';b.appendChild(banniere(lireForm()));}
  function ouvrirForm(p){EDIT=p?p.id:null;$('f-titre').textContent=p?'Modifier la publicité':'Nouvelle publicité';
    CH.forEach(function(k){$('f-'+k).value=p&&p[k]!=null?String(p[k]):(k==='poids'?'1':(k==='payant'?'false':''));});
    $('f-titre-pub').value=p?p.titre||'':'';$('f-err').textContent='';$('form').classList.remove('cache');majApercu();window.scrollTo(0,0);}
  $('form').addEventListener('input',majApercu);
  $('nouv').onclick=function(){ouvrirForm(null);};
  $('f-annule').onclick=function(){$('form').classList.add('cache');};
  $('f-ok').onclick=function(){var b=this,o=lireForm();if(EDIT)o.id=EDIT;b.disabled=true;
    api('/admin/pubs/save',o).then(function(r){b.disabled=false;if(!r.ok){$('f-err').textContent=r.error||'Erreur.';return;}$('form').classList.add('cache');charger();});};
  $('ad-ok').onclick=function(){var b=this;b.disabled=true;$('ad-err').textContent='';
    api('/admin/login',{password:$('ad-mdp').value,code:$('ad-code').value.replace(/\\D/g,'')}).then(function(r){b.disabled=false;
      if(r.ok&&r.session){SES=r.session;try{sessionStorage.setItem('adm_session',SES);}catch(e){}return charger();}
      $('ad-err').textContent=r.error==='trop_de_tentatives'?'Trop de tentatives. Réessayez dans 15 minutes.':(r.error==='code_requis'?'Entrez le code à 6 chiffres.':'Mot de passe ou code incorrect.');});};
  function etat(p){if(!p.actif)return'En pause';if(p.debut&&p.debut>AUJ)return'Programmée à partir du '+dFr(p.debut);if(p.fin&&p.fin<AUJ)return'Terminée le '+dFr(p.fin);return'En ligne';}
  function charger(){api('/admin/pubs').then(function(r){if(!r.ok){if(r.error==='unauthorized'||!r.error){SES=null;montrer('e-log');}else alert(r.error);return;}
    DATA=r.pubs;AUJ=r.aujourdhui;afficher();montrer('e-liste');});}
  function afficher(){var box=$('liste');box.innerHTML='';
    if(!DATA.length)box.appendChild(el('p','Aucune publicité pour le moment. Cliquez sur « Nouvelle publicité ».','gris'));
    DATA.forEach(function(p){var c=el('div',null,'carte'),t=el('div',null,'tete'),g=el('div');
      g.appendChild(el('h2',p.partenaire));g.appendChild(el('div',etat(p)+(p.payant?' · partenaire payant'+(p.prix_fcfa!=null?' ('+fcfa(p.prix_fcfa)+')':''):' · mon activité')+' · fréquence '+(p.poids||1),'etat'));
      g.appendChild(el('div',(p.debut||p.fin)?('Du '+(p.debut?dFr(p.debut):'début')+' au '+(p.fin?dFr(p.fin):'sans fin')):'Sans date de fin','gris'));t.appendChild(g);
      var a=el('div',null,'actions'),b1=el('button','Modifier','btn2'),b2=el('button',p.actif?'Mettre en pause':'Remettre en ligne','btn2'),b3=el('button','Supprimer','lien-rouge');
      a.appendChild(b1);a.appendChild(b2);a.appendChild(b3);t.appendChild(a);c.appendChild(t);
      var ch=el('div',null,'chiffres'),taux=p.vues?Math.round((p.clics||0)/p.vues*1000)/10:0;
      [['Affichages',p.vues||0],['Clics',p.clics||0],['Taux de clic',String(taux).replace('.',',')+' %']].forEach(function(x){var d=el('div',x[0]+' ');d.appendChild(el('b',String(x[1])));ch.appendChild(d);});
      c.appendChild(ch);c.appendChild(banniere(p));var zone=el('div');c.appendChild(zone);
      b1.onclick=function(){ouvrirForm(p);};
      b2.onclick=function(){b2.disabled=true;api('/admin/pubs/toggle',{id:p.id}).then(function(r){b2.disabled=false;if(!r.ok)return alert(r.error||'Erreur');charger();});};
      b3.onclick=function(){zone.innerHTML='';var q=el('div',null,'ask');q.appendChild(document.createTextNode('Supprimer définitivement ? Tapez SUPPRIMER :'));
        var i=document.createElement('input');q.appendChild(i);var ok=el('button','Supprimer','lien-rouge');ok.disabled=true;var no=el('button','Annuler','btn2');q.appendChild(ok);q.appendChild(no);zone.appendChild(q);i.focus();
        i.oninput=function(){ok.disabled=i.value.trim().toUpperCase()!=='SUPPRIMER';};no.onclick=function(){zone.innerHTML='';};
        ok.onclick=function(){ok.disabled=true;api('/admin/pubs/delete',{id:p.id}).then(function(r){if(!r.ok)return alert(r.error||'Erreur');charger();});};};
      box.appendChild(c);});}
  if(SES)charger();else montrer('e-log');
})();
</script></body></html>`;
