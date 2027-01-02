/* Schickt den angemeldeten Geräten der Familie eine Mitteilung, wenn es Neues gibt.
   Läuft bei GitHub (Actions). Dieser Code ist öffentlich; alles Vertrauliche steckt im Geheimnis MITTEILUNG. Ins Protokoll kommen nur Anzahlen.
   Nur Web-Standards, keine fremden Pakete: Verschlüsselung nach RFC 8291, Absendernachweis nach RFC 8292. */
const text = new TextEncoder(), S = crypto.subtle;
const zu64 = u => { let s = ""; new Uint8Array(u).forEach(x => { s += String.fromCharCode(x); }); return btoa(s); };
const von64 = s => Uint8Array.from(atob(s.replace(/\s/g, "").replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
const zuUrl = u => zu64(u).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const reihe = (...l) => { const r = new Uint8Array(l.reduce((s, x) => s + x.length, 0)); let i = 0; for (const x of l) { r.set(x, i); i += x.length; } return r; };
const hkdf = async (salz, stoff, info, n) => new Uint8Array(await S.deriveBits({ name: "HKDF", hash: "SHA-256", salt: salz, info }, await S.importKey("raw", stoff, "HKDF", false, ["deriveBits"]), n * 8));

/* Inhalt so verschlüsseln, dass ihn nur das eine Gerät lesen kann. fest: nur für die Prüfung mit bekannten Werten */
export async function verschluesseln(klar, p256dh, auth, fest) {
  const kurve = { name: "ECDH", namedCurve: "P-256" }, geraet = von64(p256dh), paar = fest?.paar || await S.generateKey(kurve, true, ["deriveBits"]), salz = fest?.salz || crypto.getRandomValues(new Uint8Array(16));
  const eigen = new Uint8Array(await S.exportKey("raw", paar.publicKey)), gemeinsam = new Uint8Array(await S.deriveBits({ name: "ECDH", public: await S.importKey("raw", geraet, kurve, false, []) }, paar.privateKey, 256));
  const stoff = await hkdf(von64(auth), gemeinsam, reihe(text.encode("WebPush: info\0"), geraet, eigen), 32);
  const schluessel = await hkdf(salz, stoff, text.encode("Content-Encoding: aes128gcm\0"), 16), nonce = await hkdf(salz, stoff, text.encode("Content-Encoding: nonce\0"), 12);
  const daten = new Uint8Array(await S.encrypt({ name: "AES-GCM", iv: nonce }, await S.importKey("raw", schluessel, "AES-GCM", false, ["encrypt"]), reihe(klar, new Uint8Array([2]))));
  return reihe(salz, new Uint8Array([0, 0, 16, 0, eigen.length]), eigen, daten);
}
/* Nachweis, wer sendet: kurzlebig und nur für den jeweiligen Zustelldienst gültig */
export async function nachweis(jwk, ziel, absender, jetzt = Date.now()) {
  const teil = o => zuUrl(text.encode(JSON.stringify(o))), kopf = teil({ typ: "JWT", alg: "ES256" }) + "." + teil({ aud: new URL(ziel).origin, exp: Math.floor(jetzt / 1000) + 12 * 3600, sub: absender });
  const k = await S.importKey("jwk", { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d }, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  return `vapid t=${kopf}.${zuUrl(await S.sign({ name: "ECDSA", hash: "SHA-256" }, k, text.encode(kopf)))}, k=${zuUrl(reihe(new Uint8Array([4]), von64(jwk.x), von64(jwk.y)))}`;
}
export const anfrage = async (abo, m, G) => ({ ziel: abo[0], kopf: { TTL: "86400", Urgency: "normal", "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", Authorization: await nachweis(G.vapid, abo[0], G.absender) }, koerper: await verschluesseln(text.encode(JSON.stringify(m)), abo[1], abo[2]) });

/* Unsere Ablagen: AES-GCM wie in den Apps */
const lager = k => S.importKey("raw", von64(k), "AES-GCM", false, ["encrypt", "decrypt"]);
export const oeffnen = async (k, s) => { const D = JSON.parse(s); return JSON.parse(new TextDecoder().decode(await S.decrypt({ name: "AES-GCM", iv: von64(D.iv) }, await lager(k), von64(D.daten)))); };
export const packen = async (k, o) => { const iv = crypto.getRandomValues(new Uint8Array(12)); return JSON.stringify({ iv: zu64(iv), daten: zu64(await S.encrypt({ name: "AES-GCM", iv }, await lager(k), text.encode(JSON.stringify(o)))) }); };

/* Was ist neu? Nur Tage bis heute (thailändische Zeit): Pläne und Proben für später lösen nichts aus. */
const MON = ["Januar", "Februar", "März", "April", "Mai", "Juni", "Juli", "August", "September", "Oktober", "November", "Dezember"];
/* Höchstens n Zeichen, gekürzt wird zwischen zwei Wörtern */
export const kurz = (s, n) => { const z = [...s.replace(/\s+/g, " ").trim()]; if (z.length <= n) return z.join(""); const t = z.slice(0, n - 1).join(""), w = z[n - 1] === " " ? t.length : t.lastIndexOf(" "); return t.slice(0, w > n * .6 ? w : t.length).replace(/[\s.,;:–-]+$/, "") + "…"; };
/* Zwischen zwei Mitteilungen liegt mindestens eine Stunde. In der Merkliste steht neben den Kennungen der Zeitpunkt der letzten als „@Millisekunden“ */
export const ABSTAND = 3600000;
export const wartezeit = (ids, jetzt) => { const t = Math.max(0, ...ids.filter(x => x[0] === "@").map(x => +x.slice(1) || 0)); return Math.min(ABSTAND, Math.max(0, t + ABSTAND - jetzt)); };
export const gemerkt = (ids, frisch, jetzt) => [...ids.filter(x => x[0] !== "@"), ...frisch, "@" + jetzt];
export const tagIn = (zone, ms) => new Intl.DateTimeFormat("en-CA", { timeZone: zone, year: "numeric", month: "2-digit", day: "2-digit" }).format(ms);
export const stundeIn = (zone, ms) => +new Intl.DateTimeFormat("en-GB", { timeZone: zone, hour: "2-digit", hourCycle: "h23" }).format(ms);
export const nachtruhe = ms => { const s = stundeIn("Europe/Berlin", ms); return s >= 22 || s < 8; };
export function neues(tagebuch, gemeldet, heute) {
  const neu = l => (l || []).filter(x => x.d <= heute && !gemeldet.has(x.i));
  return { eintraege: neu(tagebuch.eintraege), fotos: neu(tagebuch.fotos) };
}
/* Der Text muss ungekürzt in die Vorschau passen: Titel bis 35 Zeichen mit der Anzahl, darunter höchstens 80 Zeichen aus den Beschriftungen */
const PLATZ = 80;
export function meldung({ eintraege, fotos }) {
  const tage = [...new Set([...eintraege, ...fotos].map(x => x.d))], n = fotos.length, v = fotos.filter(x => x.m).length, f = n - v, d = tage.length === 1 && new Date(tage[0]);
  const sauber = (l, k) => l.map(x => (x[k] || "").trim()).filter(Boolean), texte = sauber(eintraege, "t"), schrift = sauber(fotos, "b"), teil = (z, wort) => z === 1 ? `1 ${wort}` : `${z} ${wort}s`, bilder = [f && teil(f, "Foto"), v && teil(v, "Video")].filter(Boolean).join(" und ");
  const reihen = (l, platz) => { let t = ""; for (const x of l) { const mehr = t ? t + " · " + x : x; if ([...mehr].length > platz) return t || kurz(x, platz); t = mehr; } return t; };                          // nur ganze Beschriftungen, so viele wie passen
  const mit = texte.length && n ? ` · Dazu ${bilder}` : "", x = texte.length ? reihen(texte, PLATZ - mit.length) + mit : reihen(schrift, PLATZ) || (d ? `Vom ${d.getUTCDate()}. ${MON[d.getUTCMonth()]}` : "Jetzt ansehen");
  return { t: texte.length ? "Neues aus Thailand" : n === 1 ? `Neues ${v ? "Video" : "Foto"} aus Thailand` : f && v ? `Neu: ${bilder}` : `${n} neue ${v ? "Videos" : "Fotos"} aus Thailand`, x, z: n && !texte.length ? (n === 1 ? `#/heute/${tage[0]}/${fotos[0].i}` : `#/fotos/${fotos[0].i}`) : d ? "#/heute/" + tage[0] : "#/fotos" };            // ein Bild: groß öffnen; mehrere: Fotoseite beim ersten neuen; mit Text: der Tag
}

async function los(umgebung, runde = 0) {
  const { GEHEIM, GH, ART, GITHUB_REPOSITORY: HIER, GITHUB_SHA } = umgebung, jetzt = Date.now(), probe = ART === "workflow_dispatch";
  if (!GEHEIM) return console.log("Noch kein Geheimnis hinterlegt, nichts zu tun.");
  const G = JSON.parse(GEHEIM), api = "https://api.github.com/repos/", ruf = (marke, u, mehr = {}) => fetch(api + u, { ...mehr, headers: { Accept: "application/vnd.github+json", Authorization: "Bearer " + marke, "User-Agent": "mitteilung" } });
  const lies = async (marke, u) => { const r = await ruf(marke, u); if (r.status === 404) return {}; if (!r.ok) throw new Error("Ablage antwortet " + r.status); const j = await r.json(); return { sha: j.sha, s: new TextDecoder().decode(von64(j.content)) }; };
  const schreib = (marke, u, s, sha, grund) => ruf(marke, u, { method: "PUT", body: JSON.stringify({ message: grund, content: zu64(text.encode(s)), ...(sha ? { sha } : {}) }) });
  let m;
  if (probe) m = { t: "Testmitteilung", x: "Es klappt. So meldet sich die App bei neuen Fotos und Einträgen.", z: "#/fotos" };
  else {
    if (nachtruhe(jetzt)) return console.log("Nachtruhe, wird morgens nachgeholt.");
    if (ART === "push") { const l = await (await ruf(GH, `${HIER}/commits?path=tagebuch.json&per_page=1`)).json(); if (l[0]?.sha !== GITHUB_SHA) return console.log("Es kam noch etwas dazu, der spätere Lauf übernimmt."); }
    if (ART === "schedule") { const l = await (await ruf(GH, `${HIER}/commits?path=tagebuch.json&per_page=1`)).json(); if (jetzt - Date.parse(l[0]?.commit?.committer?.date) < 13 * 60000) return console.log("Gerade erst hochgeladen, der Lauf nach dem Sammeln übernimmt."); }
    const tb = await lies(GH, HIER + "/contents/tagebuch.json"); if (!tb.s) return console.log("Noch kein Tagebuch.");
    const ort = G.gaeste + "/contents/gemeldet.json", alt = await lies(G.marke, ort), ids = alt.s ? JSON.parse(alt.s) : [], N = neues(await oeffnen(G.tagebuch, tb.s), new Set(ids), tagIn("Asia/Bangkok", jetzt)), frisch = [...N.eintraege, ...N.fotos].map(x => x.i);
    if (!frisch.length) return console.log("Nichts Neues.");
    const warten = wartezeit(ids, jetzt);                                                                          // bis die Stunde um ist, sammelt dieser Lauf weiter und prüft dann alles noch einmal
    if (warten) { if (runde > 1) return console.log("Ein späterer Lauf übernimmt."); console.log(`Die letzte Mitteilung ist noch keine Stunde her, weiter in ${Math.ceil(warten / 60000)} Minuten.`); await new Promise(ok => setTimeout(ok, warten + 2000)); return los(umgebung, runde + 1); }
    const w = await schreib(G.marke, ort, JSON.stringify(gemerkt(ids, frisch, jetzt)), alt.sha, "Gemeldet");                 // erst merken, dann senden: lieber einmal zu wenig als doppelt
    if (w.status === 409 || w.status === 422) return console.log("Ein anderer Lauf war schneller."); if (!w.ok) throw new Error("Merken klappt nicht: " + w.status);
    m = meldung(N);
  }
  const wo = G.gaeste + "/contents/gaeste.json", g = await lies(G.marke, wo); if (!g.s) return console.log("Noch keine Geräte.");
  const geraete = Object.entries(await oeffnen(G.liste, g.s)).filter(([, e]) => Array.isArray(e?.[2]?.s) && (!probe || e[2].n.trim().toLowerCase() === G.probe)), tot = []; let gut = 0, schlecht = 0;
  for (const [id, e] of geraete) {
    try { const a = await anfrage(e[2].s, m, G), r = await fetch(a.ziel, { method: "POST", headers: a.kopf, body: a.koerper }); if (r.ok) gut++; else { if (r.status === 404 || r.status === 410) tot.push([id, e[2].s[0]]); else { schlecht++; console.log("Zustelldienst antwortet", r.status); } } }
    catch { schlecht++; }
  }
  for (let v = 0; tot.length && v < 4; v++) {                                                                      // abgemeldete Geräte aus der Liste nehmen
    const l = await lies(G.marke, wo), o = await oeffnen(G.liste, l.s); tot.forEach(([id, ziel]) => { if (o[id]?.[2]?.s?.[0] === ziel) delete o[id][2].s; });
    if ((await schreib(G.marke, wo, await packen(G.liste, o), l.sha, "Abgemeldet")).ok) break;
  }
  console.log(`Geräte: ${geraete.length}, zugestellt: ${gut}, abgemeldet: ${tot.length}, Fehler: ${schlecht}`);
  if (schlecht && !gut) process.exitCode = 1;
}
if (globalThis.process?.env?.GITHUB_ACTIONS) await los(process.env);
