/* ─────────────────────────────────────────────────────────────────────────
   TIINDA, Espace partenaire (influenceurs)
   ─────────────────────────────────────────────────────────────────────────
   Branché depuis server.js par :  require('./partenaire')(app, outils)

   Pages (servies par ce serveur)
     GET /partenaire         espace de l'influenceur (connexion + tableau de suivi)
     GET /partenaire/admin   espace de James : accès, paiements, relevés

   Comptes partenaires
     - L'influenceur existe déjà dans la table « influenceurs » (code promo).
     - James génère un code d'accès à usage unique (48 h) depuis /partenaire/admin.
     - Première connexion : code partenaire + code d'accès, choix du mot de passe,
       liaison de Google Authenticator (QR code).
     - Ensuite : code partenaire + mot de passe, puis code à 6 chiffres.
       « Faire confiance à cet appareil » évite le code pendant 30 jours.

   Règle de commission
     Un client compte quand il s'est inscrit avec le code ET qu'un de ses colis
     est parti vers le Congo (expedie_at renseigné) avec des frais d'envoi d'au
     moins PARTENAIRE_MIN_FRAIS_FCFA (variable Render, 5 000 FCFA par défaut,
     soit environ 7,62 €). La commission (commission_fcfa de l'influenceur)
     est due une seule fois par client, le mois de ce premier colis.

   Ne touche à aucune route existante : seules des routes /partenaire* et
   /admin/partenaires* sont ajoutées. Les données client montrées à
   l'influenceur se limitent à l'identifiant TI et aux dates.
   ───────────────────────────────────────────────────────────────────────── */

const crypto = require('crypto');

const SESSION_MS = 12 * 3600000;          // session partenaire : 12 h
const APPAREIL_MS = 30 * 86400000;        // appareil de confiance : 30 jours
const ACTIVATION_MS = 48 * 3600000;       // code d'accès : 48 h
const TAUX_FCFA = 655.957;

module.exports = function brancherPartenaire(app, o) {
  const { db, rateLimit, clientIp, b64url, SESSION_KEY, base32Decode, totpCode,
          requireAdmin, hashPassword, verifyPassword } = o;

  const minFraisFcfa = () => {
    const v = parseInt(String(process.env.PARTENAIRE_MIN_FRAIS_FCFA || '5000').replace(/\s/g, ''), 10);
    return v >= 0 ? v : 5000;
  };
  const minFraisEur = () => Math.round(minFraisFcfa() / TAUX_FCFA * 100) / 100;
  const now = () => new Date().toISOString();
  const sha = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
  const normCode = (c) => String(c || '').trim().toUpperCase().replace(/[^A-Z0-9_\-]/g, '');
  const pasDeBase = (res) => res.json({ ok: false, error: 'no_db' });
  const erreur = (res, quoi, err) => { console.error('partenaire ' + quoi + ':', err && err.message); res.status(500).json({ ok: false, error: 'server_error' }); };

  /* ── Jetons signés ───────────────────────────────────────────────────── */
  function signer(prefixe, obj, dureeMs) {
    const payload = b64url(JSON.stringify(Object.assign({}, obj, { exp: Date.now() + dureeMs })));
    const sig = b64url(crypto.createHmac('sha256', SESSION_KEY).update(prefixe + ':' + payload).digest());
    return payload + '.' + sig;
  }
  function lire(prefixe, jeton) {
    if (!jeton || typeof jeton !== 'string' || jeton.indexOf('.') < 0) return null;
    const [payload, sig] = jeton.split('.');
    const attendu = b64url(crypto.createHmac('sha256', SESSION_KEY).update(prefixe + ':' + payload).digest());
    if (!sig || sig.length !== attendu.length) return null;
    try { if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(attendu))) return null; } catch (e) { return null; }
    let d; try { d = JSON.parse(Buffer.from(payload.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString()); } catch (e) { return null; }
    if (!d || !d.exp || Date.now() > d.exp) return null;
    return d;
  }

  /* ── Google Authenticator ────────────────────────────────────────────── */
  function base32Encode(buf) {
    const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let bits = 0, val = 0, out = '';
    for (const b of buf) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += A[(val >>> (bits - 5)) & 31]; bits -= 5; } }
    if (bits > 0) out += A[(val << (5 - bits)) & 31];
    return out;
  }
  function compteurTotp(secret, code, dernier) {
    const c = String(code || '').replace(/\D/g, '');
    if (c.length !== 6 || !secret) return -1;
    const key = base32Decode(secret);
    const t = Math.floor(Date.now() / 30000);
    for (let d = -1; d <= 1; d++) {
      const ctr = t + d;
      if (ctr <= Number(dernier || 0)) continue;
      const a = Buffer.from(totpCode(key, ctr)), b = Buffer.from(c);
      if (a.length === b.length && crypto.timingSafeEqual(a, b)) return ctr;
    }
    return -1;
  }
  function aleatoire(n) {
    const A = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const bytes = crypto.randomBytes(n); let s = '';
    for (let i = 0; i < n; i++) s += A[bytes[i] % A.length];
    return s;
  }
  // Empreinte du secret : un appareil de confiance n'est plus valable si l'accès est réinitialisé.
  const empreinte = (inf) => sha('app:' + (inf.totp_secret || '') + ':' + (inf.mdp_hash || '')).slice(0, 16);

  /* ── Session partenaire ──────────────────────────────────────────────── */
  async function chargerPartenaire(code) {
    const { data } = await db.from('influenceurs').select('*').eq('code', normCode(code)).maybeSingle();
    return data || null;
  }
  async function requirePartenaire(req, res, next) {
    const d = lire('part', req.headers['x-part-session']);
    if (!d || !d.c || !db) return res.status(401).json({ ok: false, error: 'unauthorized' });
    const inf = await chargerPartenaire(d.c);
    if (!inf || !inf.actif || !inf.totp_secret || d.f !== empreinte(inf)) return res.status(401).json({ ok: false, error: 'unauthorized' });
    req.partenaire = inf; next();
  }
  function ouvrirSession(inf, confiance) {
    const r = { ok: true, session: signer('part', { c: inf.code, f: empreinte(inf) }, SESSION_MS), nom: inf.nom, code: inf.code };
    if (confiance) r.appareil = signer('partapp', { c: inf.code, f: empreinte(inf) }, APPAREIL_MS);
    return r;
  }

  /* ── Calcul des chiffres ─────────────────────────────────────────────── */
  const moisBzv = (iso) => new Date(new Date(iso).getTime() + 3600000).toISOString().slice(0, 7); // Brazzaville = UTC+1
  const jourBzv = (iso) => new Date(new Date(iso).getTime() + 3600000).toISOString().slice(0, 10);
  function fraisColis(c) {
    const f = Number(c.frais_envoi || 0) - Number(c.remise || 0);
    if (Number(c.frais_envoi || 0) > 0) return Math.max(0, f);
    const kg = Number(c.poids || 0);
    if (!kg) return 0;
    const L = Number(c.longueur || 0), W = Number(c.largeur || 0), H = Number(c.hauteur || 0);
    const pf = (L && W && H) ? Math.ceil(Math.max(kg, (L * W * H) / 1000 / 6.26)) : Math.ceil(kg);
    return pf * 15;
  }
  async function enMorceaux(ids, fn) {
    const out = [];
    for (let i = 0; i < ids.length; i += 200) {
      const { data, error } = await fn(ids.slice(i, i + 200));
      if (error) throw new Error(error.message);
      out.push(...(data || []));
    }
    return out;
  }
  async function calculer(inf, mois) {
    const min = minFraisEur();
    const com = Number(inf.commission_fcfa || 0);
    const { data: clients, error } = await db.from('clients').select('id, tiinda_id, created_at').eq('code_influenceur', inf.code).limit(10000);
    if (error) throw new Error(error.message);
    const ids = (clients || []).map((c) => c.id);
    // select('*') : on ne dépend d'aucune colonne optionnelle (remise, expedie_at…).
    const colis = ids.length ? await enMorceaux(ids, (part) => db.from('colis').select('*').in('client_id', part)) : [];
    const PARTIS = ['expedie', 'arrive', 'disponible', 'livre'];
    const depart = (c) => c.expedie_at || (PARTIS.includes(c.statut) ? (c.updated_at || c.created_at) : null);
    const premier = {};
    colis.map((c) => ({ c, d: depart(c) }))
      .filter((x) => x.d && fraisColis(x.c) >= min)
      .sort((a, b) => String(a.d).localeCompare(String(b.d)))
      .forEach((x) => { if (!premier[x.c.client_id]) premier[x.c.client_id] = x.d; });

    const lignes = (clients || []).map((c) => ({
      client: c.tiinda_id || '—',
      inscrit: c.created_at,
      premier_colis: premier[c.id] || null,
    }));
    const { data: paiements } = await db.from('paiements_influenceurs').select('id, mois, montant_fcfa, moyen, note, created_at')
      .eq('code', inf.code).order('created_at', { ascending: false }).limit(500);
    const pay = paiements || [];

    const qualifies = lignes.filter((l) => l.premier_colis);
    const totalGagne = qualifies.length * com;
    const totalVerse = pay.reduce((s, p) => s + Number(p.montant_fcfa || 0), 0);
    const duMois = (m) => qualifies.filter((l) => moisBzv(l.premier_colis) === m).length * com;
    const verseMois = (m) => pay.filter((p) => p.mois === m).reduce((s, p) => s + Number(p.montant_fcfa || 0), 0);

    // Mois proposés : du premier inscrit (ou d'aujourd'hui) jusqu'au mois en cours.
    const courant = moisBzv(now());
    const debut = lignes.reduce((m, l) => { const x = moisBzv(l.inscrit); return x < m ? x : m; }, courant);
    const listeMois = [];
    for (let [y, m] = debut.split('-').map(Number); ; ) {
      const s = y + '-' + String(m).padStart(2, '0');
      listeMois.unshift(s);
      if (s >= courant || listeMois.length > 60) break;
      m++; if (m > 12) { m = 1; y++; }
    }
    const mo = /^\d{4}-\d{2}$/.test(mois || '') ? mois : courant;

    const duMoisChoisi = duMois(mo);
    const clientsMois = lignes
      .filter((l) => moisBzv(l.inscrit) === mo || (l.premier_colis && moisBzv(l.premier_colis) === mo))
      .sort((a, b) => String(b.inscrit).localeCompare(String(a.inscrit)))
      .map((l) => {
        const compte = l.premier_colis && moisBzv(l.premier_colis) === mo;
        return {
          client: l.client,
          inscrit: jourBzv(l.inscrit),
          premier_colis: l.premier_colis ? jourBzv(l.premier_colis) : null,
          statut: l.premier_colis ? (compte ? 'envoye' : 'deja_compte') : 'attente',
          commission_fcfa: compte ? com : 0,
        };
      });
    return {
      partenaire: { code: inf.code, nom: inf.nom, reduction_pct: inf.reduction_pct, commission_fcfa: com },
      regle: { min_frais_eur: min, min_frais_fcfa: minFraisFcfa() },
      mois: mo, mois_disponibles: listeMois,
      chiffres: {
        inscrits_mois: lignes.filter((l) => moisBzv(l.inscrit) === mo).length,
        premiers_colis_mois: qualifies.filter((l) => moisBzv(l.premier_colis) === mo).length,
        gains_mois_fcfa: duMoisChoisi,
        verse_mois_fcfa: verseMois(mo),
        inscrits_total: lignes.length,
        premiers_colis_total: qualifies.length,
        gagne_total_fcfa: totalGagne,
        verse_total_fcfa: totalVerse,
        reste_a_payer_fcfa: Math.max(0, totalGagne - totalVerse),
      },
      clients: clientsMois,
      paiements: pay.map((p) => ({ id: p.id, mois: p.mois, montant_fcfa: p.montant_fcfa, moyen: p.moyen, date: jourBzv(p.created_at) })),
    };
  }

  /* ── Routes partenaire ───────────────────────────────────────────────── */
  // Étape 1 : code partenaire + mot de passe. Appareil de confiance valide → session directe.
  app.post('/partenaire/api/login', async (req, res) => {
    try {
      if (!db) return pasDeBase(res);
      const ip = clientIp(req);
      if (!rateLimit('part-login:' + ip, 8, 15 * 60000)) return res.status(429).json({ ok: false, error: 'trop_de_tentatives' });
      const b = req.body || {};
      const inf = await chargerPartenaire(b.code);
      if (!inf || !inf.actif || !inf.mdp_hash || !inf.totp_secret || !verifyPassword(b.mot_de_passe, inf.mdp_hash)) {
        console.warn('partenaire login refusé', normCode(b.code), ip);
        return res.status(401).json({ ok: false, error: 'identifiants' });
      }
      const app_ = lire('partapp', b.appareil);
      if (app_ && app_.c === inf.code && app_.f === empreinte(inf)) {
        await db.from('influenceurs').update({ derniere_connexion: now() }).eq('code', inf.code);
        return res.json(ouvrirSession(inf, false));
      }
      res.json({ ok: true, etape: 'code', jeton: signer('part1', { c: inf.code }, 5 * 60000) });
    } catch (err) { erreur(res, 'login', err); }
  });

  // Étape 2 : code Google Authenticator.
  app.post('/partenaire/api/code', async (req, res) => {
    try {
      if (!db) return pasDeBase(res);
      if (!rateLimit('part-code:' + clientIp(req), 8, 15 * 60000)) return res.status(429).json({ ok: false, error: 'trop_de_tentatives' });
      const b = req.body || {};
      const d = lire('part1', b.jeton);
      if (!d) return res.status(401).json({ ok: false, error: 'jeton_expire' });
      const inf = await chargerPartenaire(d.c);
      if (!inf || !inf.actif) return res.status(401).json({ ok: false, error: 'identifiants' });
      const ctr = compteurTotp(inf.totp_secret, b.code, inf.dernier_compteur);
      if (ctr < 0) return res.status(401).json({ ok: false, error: 'code_invalide' });
      await db.from('influenceurs').update({ dernier_compteur: ctr, derniere_connexion: now() }).eq('code', inf.code);
      res.json(ouvrirSession(inf, !!b.confiance));
    } catch (err) { erreur(res, 'code', err); }
  });

  // Première connexion, étape 1 : code partenaire + code d'accès donné par James.
  app.post('/partenaire/api/activation/debut', async (req, res) => {
    try {
      if (!db) return pasDeBase(res);
      if (!rateLimit('part-act:' + clientIp(req), 6, 15 * 60000)) return res.status(429).json({ ok: false, error: 'trop_de_tentatives' });
      const b = req.body || {};
      const inf = await chargerPartenaire(b.code);
      const ok = inf && inf.actif && inf.activation_hash && inf.activation_hash === sha(String(b.code_acces || '').trim().toUpperCase().replace(/[^A-Z0-9\-]/g, ''))
        && inf.activation_expire && Date.now() < new Date(inf.activation_expire).getTime();
      if (!ok) return res.status(401).json({ ok: false, error: 'code_acces_invalide' });
      const secret = base32Encode(crypto.randomBytes(20));
      await db.from('influenceurs').update({ totp_secret_tmp: secret }).eq('code', inf.code);
      res.json({
        ok: true, nom: inf.nom, secret,
        jeton: signer('partact', { c: inf.code }, 20 * 60000),
        otpauth: 'otpauth://totp/' + encodeURIComponent('Tiinda:' + inf.code) + '?secret=' + secret + '&issuer=Tiinda&digits=6&period=30',
      });
    } catch (err) { erreur(res, 'activation debut', err); }
  });

  // Première connexion, étape 2 : mot de passe choisi + premier code de l'application.
  app.post('/partenaire/api/activation/fin', async (req, res) => {
    try {
      if (!db) return pasDeBase(res);
      const b = req.body || {};
      const d = lire('partact', b.jeton);
      if (!d) return res.status(401).json({ ok: false, error: 'jeton_expire' });
      const mdp = String(b.mot_de_passe || '');
      if (mdp.length < 10 || !/[A-Z]/.test(mdp) || !/\d/.test(mdp)) return res.json({ ok: false, error: 'mot_de_passe_faible' });
      const inf = await chargerPartenaire(d.c);
      if (!inf || !inf.totp_secret_tmp || !inf.activation_hash) return res.status(401).json({ ok: false, error: 'activation_impossible' });
      const ctr = compteurTotp(inf.totp_secret_tmp, b.code, 0);
      if (ctr < 0) return res.json({ ok: false, error: 'code_invalide' });
      const maj = {
        mdp_hash: hashPassword(mdp), totp_secret: inf.totp_secret_tmp, totp_secret_tmp: null,
        activation_hash: null, activation_expire: null, active_le: now(), dernier_compteur: ctr, derniere_connexion: now(),
      };
      const { error } = await db.from('influenceurs').update(maj).eq('code', inf.code);
      if (error) return res.json({ ok: false, error: 'enregistrement_impossible' });
      res.json(ouvrirSession(Object.assign({}, inf, maj), !!b.confiance));
    } catch (err) { erreur(res, 'activation fin', err); }
  });

  app.get('/partenaire/api/tableau', requirePartenaire, async (req, res) => {
    try { res.json(Object.assign({ ok: true }, await calculer(req.partenaire, req.query.mois))); }
    catch (err) { erreur(res, 'tableau', err); }
  });

  /* ── Routes James (session admin) ────────────────────────────────────── */
  app.get('/admin/partenaires', requireAdmin, async (req, res) => {
    try {
      if (!db) return pasDeBase(res);
      const { data: infs, error } = await db.from('influenceurs').select('*').order('created_at', { ascending: false });
      if (error) return res.json({ ok: false, error: error.message });
      const liste = [];
      for (const inf of infs || []) {
        let r;
        try { r = await calculer(inf, req.query.mois); }
        catch (e) { console.error('partenaire calcul', inf.code, e.message); return res.json({ ok: false, error: 'Calcul impossible pour ' + inf.code + ' : ' + e.message }); }
        liste.push({
          code: inf.code, nom: inf.nom, actif: inf.actif, telephone: inf.telephone || null,
          acces: inf.totp_secret ? 'actif' : (inf.activation_hash && inf.activation_expire && Date.now() < new Date(inf.activation_expire).getTime() ? 'en_attente' : 'aucun'),
          derniere_connexion: inf.derniere_connexion || null,
          mois: r.mois, chiffres: r.chiffres, commission_fcfa: r.partenaire.commission_fcfa,
        });
      }
      res.json({ ok: true, partenaires: liste, regle: { min_frais_eur: minFraisEur(), min_frais_fcfa: minFraisFcfa() } });
    } catch (err) { erreur(res, 'admin liste', err); }
  });

  // Crée ou réinitialise l'accès : nouveau code à usage unique, ancien accès coupé.
  app.post('/admin/partenaires/acces', requireAdmin, async (req, res) => {
    try {
      if (!db) return pasDeBase(res);
      const inf = await chargerPartenaire((req.body || {}).code);
      if (!inf) return res.json({ ok: false, error: 'introuvable' });
      const code = aleatoire(4) + '-' + aleatoire(4);
      const { error } = await db.from('influenceurs').update({
        activation_hash: sha(code), activation_expire: new Date(Date.now() + ACTIVATION_MS).toISOString(),
        mdp_hash: null, totp_secret: null, totp_secret_tmp: null, dernier_compteur: 0, active_le: null,
      }).eq('code', inf.code);
      if (error) return res.json({ ok: false, error: error.message });
      res.json({ ok: true, code: inf.code, code_acces: code, expire_dans_h: 48 });
    } catch (err) { erreur(res, 'admin acces', err); }
  });

  app.post('/admin/partenaires/paiement', requireAdmin, async (req, res) => {
    try {
      if (!db) return pasDeBase(res);
      const b = req.body || {};
      const inf = await chargerPartenaire(b.code);
      if (!inf) return res.json({ ok: false, error: 'introuvable' });
      const mois = String(b.mois || '');
      const montant = parseInt(String(b.montant_fcfa || '').replace(/\s/g, ''), 10);
      if (!/^\d{4}-\d{2}$/.test(mois)) return res.json({ ok: false, error: 'Mois invalide.' });
      if (!(montant > 0)) return res.json({ ok: false, error: 'Montant invalide.' });
      const { data, error } = await db.from('paiements_influenceurs').insert({
        code: inf.code, mois, montant_fcfa: montant,
        moyen: String(b.moyen || '').slice(0, 40) || null, note: String(b.note || '').slice(0, 200) || null,
      }).select().single();
      if (error) return res.json({ ok: false, error: error.message });
      res.json({ ok: true, paiement: data });
    } catch (err) { erreur(res, 'admin paiement', err); }
  });

  app.post('/admin/partenaires/paiement/supprimer', requireAdmin, async (req, res) => {
    try {
      if (!db) return pasDeBase(res);
      const { error } = await db.from('paiements_influenceurs').delete().eq('id', (req.body || {}).id);
      res.json({ ok: !error, error: error ? error.message : undefined });
    } catch (err) { erreur(res, 'admin suppr paiement', err); }
  });

  app.get('/admin/partenaires/releve', requireAdmin, async (req, res) => {
    try {
      if (!db) return pasDeBase(res);
      const inf = await chargerPartenaire(req.query.code);
      if (!inf) return res.json({ ok: false, error: 'introuvable' });
      res.json(Object.assign({ ok: true }, await calculer(inf, req.query.mois)));
    } catch (err) { erreur(res, 'admin releve', err); }
  });

  /* ── Pages ───────────────────────────────────────────────────────────── */
  const pages = require('./partenaire-pages');
  const envoyerPage = (res, html) => {
    res.set('Content-Type', 'text/html; charset=utf-8');
    res.set('X-Frame-Options', 'DENY');
    res.set('Referrer-Policy', 'no-referrer');
    res.set('Cache-Control', 'no-store');
    res.send(html);
  };
  app.get('/partenaire', (req, res) => envoyerPage(res, pages.partenaire()));
  app.get('/partenaire/admin', (req, res) => envoyerPage(res, pages.admin()));
};
