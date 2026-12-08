# Attacco di ricombinazione di credenziali su EUDI Wallet via Digital Credentials API

Dec 7, 2026 · @Leo

## Sommario esecutivo

In una presentazione combinata via Digital Credentials API, un Relying Party registrato ma corrotto, unito alla compromissione del browser (non del wallet), può far accettare all'RP vittima credenziali SD-JWT VC di titolari diversi ricombinate in un'unica risposta. Le credenziali mdoc, nello stesso scenario, non passano.

La differenza non è un dettaglio implementativo: è un'asimmetria di progetto tra i due formati. Il `deviceSignature` dell'mdoc include l'impronta della chiave di cifratura del destinatario nella `SessionTranscript`; il KB-JWT dell'SD-JWT VC, in modalità DC API, è legato al destinatario solo dal valore `origin` — che è asserito dal browser, cioè dal componente che l'attacco compromette.

> **Verdetto.** L'attacco è plausibile per SD-JWT VC, non per mdoc, e solo quando valgono tutte queste condizioni insieme: (1) il browser è compromesso e falsifica l'`origin`; (2) l'attaccante dispone di un RP registrato corrotto, o della chiave privata del certificato di accesso di un RP; (3) l'ecosistema non implementa il controllo opzionale origine↔certificato di HAIP §5.4; (4) l'RP vittima controlla il `nonce` ma si affida al wallet per il legame con la persona. Nessuna di queste è di per sé un difetto del protocollo: sono assunzioni di fiducia dichiarate che, composte, cadono.

L'interesse per la ricerca sta nella composizione di due lacune indipendenti dell'architettura EUDI: l'assenza di un legame crittografico tra credenziali diverse (ARF Topic 18, non ancora specificato) e l'assenza, per il KB-JWT in DC API, di un legame con la chiave di cifratura della risposta (presente invece nell'mdoc). La seconda è il contributo nuovo di questa analisi.

È un'analisi preliminare: le affermazioni normative sono citate alle fonti, quelle analitiche sono marcate come tali, e la sezione finale elenca le verifiche ancora da fare prima di trasformarla in un claim pubblicabile.

## Modello di minaccia

L'obiettivo dell'attaccante è far accettare all'RP vittima un insieme di attributi che nessuna singola persona possiede: nell'esempio, il PID di Alice e il diploma di Bob, presentati come se appartenessero allo stesso utente. È un attacco all'integrità della presentazione combinata, non alla riservatezza.

**Capacità richieste all'attaccante:**

1. Un Relying Party corrotto, chiamato RP', **registrato legittimamente** nell'ecosistema: possiede un proprio certificato di accesso (WRPAC) valido e può quindi firmare richieste che il wallet accetta. In alternativa, la chiave privata del WRPAC di un RP esistente.
2. Il controllo dei **browser** di Alice e Bob, al punto da far dichiarare alla piattaforma un `origin` scelto dall'attaccante. Non serve il controllo del wallet né del sistema operativo.
3. La collaborazione di Alice e Bob, oppure la loro induzione: ciascuno deve approvare una richiesta e sbloccare la propria chiave. Con titolari complici il consenso è volontario; con vittime inconsapevoli serve ingegneria sociale, perché la schermata di consenso mostra comunque il nome di RP'.

**Assunzioni di contesto:**

- L'ecosistema usa il profilo HAIP/ETSI ma **non** implementa il controllo opzionale di HAIP §5.4 che lega l'`origin` al certificato del Verifier.
- L'RP vittima verifica le firme per singola credenziale e il `nonce`, ma adotta il *presentation-based binding*: si fida che una risposta provenga da un unico wallet integro (ARF 6.6.3.10).
- Le credenziali coinvolte sono in formato SD-JWT VC. Il caso mdoc è trattato come confronto e risulta non sfruttabile.

**Esplicitamente fuori perimetro** (e trattato nella sezione sulle varianti scartate):

- Attaccante di solo rete, senza RP registrato e senza compromissione del browser.
- Compromissione del wallet, del secure element o del boot del sistema operativo: l'EUDI Wallet applica integrità dell'applicazione, verifica del boot e chiavi in hardware, il che rende questa via molto più costosa del browser. È proprio questa asimmetria di costo a motivare la scelta del browser come bersaglio.
- Furto della sola credenziale a riposo: l'holder binding lo previene già.

## Base normativa del flusso DC API

L'attacco sfrutta il modo in cui OpenID4VP, sopra la Digital Credentials API, lega una presentazione al suo destinatario. I due valori in gioco — `origin` ed `expected_origins` — sono spesso confusi ma hanno origine diversa, ed è questa differenza il cardine dell'attacco.

| Valore | Dove sta | Chi lo stabilisce | Protetto da firma? |
| --- | --- | --- | --- |
| `expected_origins` | Dentro la Request Object firmata dall'RP | Chi firma la richiesta (l'RP, o RP') | Sì, ma l'attaccante firma la propria richiesta |
| `origin` | Fuori dalla richiesta: lo passa la piattaforma al wallet insieme a essa | Il browser o il sistema operativo | No: è un'asserzione di canale |

Punti normativi rilevanti (OpenID4VP 1.0, Appendice A):

1. La richiesta DC API è firmata ma **non cifrata**: deve restare leggibile perché il sistema operativo scelga il wallet. A essere cifrata è la risposta ([OpenID4VP A, Request](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-A)).
2. `expected_origins` è obbligatorio nelle richieste firmate. Il wallet confronta l'`origin` fornito dalla piattaforma con le voci di `expected_origins` tramite **confronto di stringhe semplice**, e restituisce errore se non combaciano ([A.2](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-A.2)).
3. Il trasporto della richiesta e dell'`origin` al wallet è specifico della piattaforma e **fuori dall'ambito** di OpenID4VP: il wallet si fida dell'origine che la piattaforma gli consegna. La resistenza al phishing poggia interamente su questa asserzione ([A.1](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-A)).
4. Nel KB-JWT dell'SD-JWT VC, in DC API, `aud` **MUST** essere l'`origin` preceduto da `origin:`, anche per richieste firmate; il `client_id` non è usato come destinatario ([A.4, Response](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-A); [B.3.6](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-B.3.6)).
5. Per l'mdoc l'handover è diverso: `OpenID4VPDCAPIHandover = [origin, nonce, jwkThumbprint]`, dove `jwkThumbprint` è l'impronta SHA-256 della chiave pubblica con cui l'RP cifra la risposta (per `dc_api.jwt`). Questa impronta entra nella `SessionTranscript` e quindi nel `deviceSignature` ([B.2.6, OpenID4VPDCAPIHandover](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-B.2.6)).

La differenza decisiva è tra i punti 4 e 5. L'mdoc lega la firma del dispositivo **sia** all'origine **sia** alla chiave di cifratura del destinatario. Il KB-JWT dell'SD-JWT la lega alla sola origine. E l'origine, al punto 3, è esattamente ciò che un browser compromesso può falsificare.

## Panoramica dell'attacco

L'RP corrotto raccoglie una presentazione da Alice e una da Bob, ciascuna legata a un'origine falsificata, poi le ricombina in un'unica risposta per l'RP vittima.

```text
  RP' (RP registrato corrotto)
     |  (1) stessa richiesta firmata a entrambi:
     |      nonce N, enc_RP', expected_origins = [O_v]
     |----------------------------->  Alice   browser compromesso: origin = O_v
     |                                  |  (2) KB-JWT(PID), aud = origin:O_v
     |<---------------------------------'
     |----------------------------->  Bob     browser compromesso: origin = O_v
     |                                  |  (2) KB-JWT(diploma), aud = origin:O_v
     |<---------------------------------'
     |  (3) ricombina: vp_token = { PID di Alice, diploma di Bob }
     |      e ricifra per l'RP vittima
     v
  RP vittima  -- verifica nonce e aud per ogni credenziale -->
                 SD-JWT VC : ACCETTA  (forgia riuscita)
                 ISO mdoc  : RIFIUTA  (thumbprint della chiave di cifratura non combacia)
```

`O_v` = origine web dell'RP vittima. Le tre fasi: (1) RP' invia a entrambi la stessa richiesta firmata col proprio certificato; (2) i due wallet rispondono con prove di possesso legate all'origine falsificata; (3) RP' ricompone PID e diploma e li inoltra. L'RP vittima accetta le SD-JWT perché ogni controllo è per singola credenziale e l'unico legame con il destinatario — l'`origin` — è stato falsificato a monte.

## L'attacco passo per passo

Sia `O_v = https://verifier.noleggio.example` l'origine dell'RP vittima. L'RP vittima ha già avviato, o avvierà, una sessione legittima con nonce `N`; l'attaccante conosce `N` perché è lui stesso a orchestrare quella sessione come client.

1. **Preparazione della richiesta.** RP' costruisce una Request Object e la firma col proprio WRPAC. Vi inserisce:
   - `nonce = N` (il nonce che l'RP vittima si aspetta nella propria sessione);
   - la **propria** chiave di cifratura effimera in `client_metadata.jwks` (enc\_RP'): la risposta sarà cifrata verso RP', non verso l'RP vittima;
   - `expected_origins = ["https://verifier.noleggio.example"]`, cioè `O_v`. Questo campo lo sceglie chi firma.
2. **Invio ai due titolari.** RP' consegna la stessa richiesta firmata ad Alice e a Bob tramite i rispettivi browser compromessi.
3. **Forgiatura dell'origine.** Ogni browser compromesso dichiara alla piattaforma `origin = O_v`, invece della propria origine reale. Il wallet confronta `O_v` con `expected_origins` (confronto di stringhe) e **trova corrispondenza**: la richiesta è accettata.
4. **Consenso e firma.** Alice approva e il suo WSCD firma un KB-JWT sul PID con `nonce = N` e `aud = origin:https://verifier.noleggio.example`. Bob fa lo stesso sul diploma. Il WSCD firma l'hash senza vedere il contesto, quindi le sue protezioni hardware non impediscono nulla.
5. **Decifratura e ricombinazione.** I wallet cifrano le risposte verso enc\_RP'; RP' le decifra (ha la chiave privata) ed estrae il PID di Alice e il diploma di Bob. Costruisce `vp_token = { pid: PID_Alice, diploma: Diploma_Bob }`.
6. **Inoltro all'RP vittima.** RP' ricifra il `vp_token` con la chiave pubblica dell'RP vittima (nota, perché è nella richiesta legittima dell'RP vittima) e lo consegna sul canale della sessione legittima.
7. **Accettazione.** L'RP vittima verifica ogni credenziale singolarmente:
   - firma dell'issuer valida su entrambe;
   - ogni KB-JWT firmato dalla chiave `cnf` della propria credenziale;
   - `nonce = N` in entrambe;
   - `aud = origin:https://verifier.noleggio.example`, che **coincide** con la propria origine.

   Nessun controllo rivela che PID e diploma provengono da wallet e persone diversi. L'RP vittima registra «Alice, laureata».

Il nodo è il passo 4: `aud` finisce per valere `origin:O_v` non perché l'attaccante possa scriverlo a mano nel KB-JWT (lo firma il WSCD onesto), ma perché il valore `origin` che il wallet vi inserisce proviene dalla piattaforma, e la piattaforma è stata compromessa. L'attaccante non falsifica una firma: fa firmare al wallet onesto un destinatario sbagliato.

## L'asimmetria tra i formati: perché SD-JWT passa e mdoc no

Lo stesso attacco, con credenziali mdoc, fallisce. La ragione è che la firma del dispositivo mdoc lega la prova non solo all'origine, ma anche alla chiave con cui verrà cifrata la risposta — che per RP' e per l'RP vittima è diversa.

| Elemento legato nella prova di possesso | SD-JWT VC (KB-JWT) | ISO mdoc (deviceSignature) |
| --- | --- | --- |
| `nonce` | sì | sì (nell'handover) |
| Destinatario | `aud = origin:<origine>` | `origin` nell'handover |
| Chiave di cifratura della risposta | **no** | **sì**: `jwkThumbprint` nella SessionTranscript |
| Timestamp | `iat` | no |

Per l'mdoc, il passo 6 dell'attacco si rompe. RP' ha fatto cifrare le risposte verso enc\_RP', quindi nella `SessionTranscript` firmata dai wallet c'è il thumbprint di enc\_RP'. Quando RP' ricifra e inoltra all'RP vittima, quest'ultimo ricostruisce la `SessionTranscript` con il thumbprint della **propria** chiave di cifratura. I due non combaciano, e il `deviceSignature` non si verifica. Non c'è modo per RP' di aggirarlo: il thumbprint corretto dipende da una chiave privata che RP' non controlla.

Per l'SD-JWT VC manca questo legame. Il KB-JWT in DC API contiene `nonce`, `aud`, `iat`, `sd_hash`: nessun riferimento alla chiave di cifratura. L'unico vincolo con il destinatario è `aud = origin:<origine>`, e l'origine è asserita dalla piattaforma. Compromesso il browser, quel vincolo è sotto controllo dell'attaccante.

**Osservazione (analitica).** Questa è un'asimmetria di *channel binding*: l'mdoc, ereditando da ISO/IEC 18013-5 la `SessionTranscript`, lega la presentazione al canale crittografico di risposta; il KB-JWT dell'SD-JWT, no. In modalità redirect la differenza conta meno, perché `aud` è il `client_id` ancorato a un certificato; ma in DC API, dove `aud` diventa l'origine fornita dalla piattaforma, la protezione dell'SD-JWT dipende interamente dall'integrità del browser. È il contributo centrale di questo documento e il punto da sottoporre a verifica indipendente.

## Condizioni necessarie e controlli che lo limitano

L'attacco riesce solo se tutte le barriere seguenti sono assenti o aggirate. Ognuna, da sola, lo blocca.

| Barriera | Dove è definita | Blocca l'attacco? | Perché nello scenario non si applica |
| --- | --- | --- | --- |
| Legame origine ↔ certificato del Verifier | HAIP §5.4 (**facoltativo**) | Sì | È un *MAY*: l'ecosistema può non imporlo |
| Channel binding della prova di possesso | Insito nell'mdoc; assente nel KB-JWT | Sì, per mdoc | Le credenziali bersaglio sono SD-JWT VC |
| Richieste firmate obbligatorie | ETSI TS 119 472-2, OIDFVP-HAIP-API-03 | No, ma alza l'asticella | Costringe l'attaccante ad avere un RP registrato (RP'), non un proxy qualunque |
| Controllo di `aud` da parte dell'RP vittima | OpenID4VP B.3.6, RFC 9901 §7.3 | No | Passa: `aud` è stato forgiato per coincidere |
| Integrità di app, boot e keystore hardware | ARF, profili Wallet | Sposta il bersaglio | Protegge il wallet, non il browser |

**HAIP §5.4 è la difesa più diretta ma non è obbligatoria.** Il profilo dice che un ecosistema *può* richiedere che il wallet verifichi che `redirect_uri`, `response_uri`, `origin` o `expected_origin` corrispondano a un'informazione nel certificato end-entity del Verifier, per esempio il suo nome DNS. Con questo controllo attivo, RP' non potrebbe dichiarare `expected_origins = [O_v]`: la sua origine dovrebbe corrispondere al **proprio** certificato, non a quello dell'RP vittima, e l'attacco cadrebbe. Essendo un *MAY*, la sua presenza dipende dall'ecosistema: è la prima cosa da verificare in un deployment reale.

**Il divieto ETSI sulle richieste non firmate è ciò che rende insufficiente un proxy.** OpenID4VP ammette richieste non firmate su DC API (`openid4vp-v1-unsigned`), in cui l'identità del Verifier è solo l'origine dichiarata dal browser. In quel caso basterebbe un intermediario di rete senza alcun certificato. Il requisito ETSI che vieta le richieste non firmate (OIDFVP-HAIP-API-03) costringe l'attaccante a possedere un RP registrato o una chiave rubata: non elimina l'attacco, ma ne alza nettamente il costo.

**Perché il browser e non il dispositivo.** L'EUDI Wallet applica integrità dell'applicazione, verifica del boot e chiavi in hardware (WSCD), rendendo la compromissione del wallet molto costosa. Il browser non gode delle stesse garanzie e, nel modello DC API, è proprio il componente a cui è delegata l'asserzione dell'origine. L'attacco sposta il bersaglio dal punto più protetto a quello più esposto, senza perdere efficacia, perché la sicurezza dell'`aud` per l'SD-JWT dipende dal browser, non dal WSCD.

## Varianti più deboli, scartate

Il percorso dell'attacco è stato isolato scartando ipotesi più semplici. Documentarle serve a delimitare con precisione cosa serve davvero.

1. **Proxy passivo che inoltra la richiesta dell'RP vittima.** Il proxy può inoltrare la richiesta firmata, ma le risposte non passano da lui (vanno al `response_uri` dell'RP, o risolvono nella scheda di origine in DC API) e comunque sono cifrate verso la chiave dell'RP vittima. Non può decifrarle né ricombinarle. Fallisce.
2. **Redirect DNS verso il proxy.** Falsificare il DNS non basta: il wallet usa HTTPS, quindi il proxy dovrebbe presentare un certificato TLS valido per il dominio dell'RP, che non ha. Servirebbe una CA malevola installata sul dispositivo — cioè di nuovo il controllo del dispositivo, che l'EUDI rende costoso. E comunque si ricadrebbe nel punto 1 sulla cifratura.
3. **RP corrotto senza forgiatura dell'origine (browser onesto).** Con un browser onesto che dichiara `origin = origine_di_RP'`, RP' ha due sole scelte: mettere `expected_origins = [O_v]` e vedersi rifiutare dal wallet (origine ≠ expected\_origins), oppure mettere `expected_origins = [origine_di_RP']` e ottenere prove con `aud = origin:origine_di_RP'`, che l'RP vittima rifiuta. Serve necessariamente che il browser menta sull'origine.
4. **RP corrotto che vuole `aud` = client\_id dell'RP vittima (flusso redirect).** Nel flusso con redirect `aud` è il `client_id`, cioè l'hash del certificato. RP' dovrebbe firmare con la chiave privata del WRPAC dell'RP vittima, che non possiede. Per questo l'attacco vive nella modalità DC API, dove `aud` è l'origine e non il certificato.

La combinazione minima che funziona è quindi precisa: **DC API + SD-JWT VC + RP registrato corrotto + browser compromesso + ecosistema senza il controllo HAIP §5.4**. Togliere uno qualsiasi di questi elementi fa cadere l'attacco.

## Contromisure

In ordine crescente di ambizione e di capacità di risolvere il problema alla radice.

1. **Rendere obbligatorio il controllo origine ↔ certificato (HAIP §5.4).** Un profilo di ecosistema che trasforma il *MAY* in *MUST* — il wallet verifica che l'`origin` corrisponda a un dato del certificato dell'RP (per esempio il nome DNS) — blocca l'attacco senza toccare i formati. È la contromisura a costo più basso e dovrebbe essere la raccomandazione immediata. Richiede però che i profili di certificato leghino l'origine al soggetto, cosa oggi lasciata agli ecosistemi.
2. **Legare il KB-JWT alla chiave di cifratura della risposta.** Portare nel KB-JWT dell'SD-JWT lo stesso channel binding che l'mdoc ha già: includere il thumbprint della chiave di cifratura del destinatario tra i valori firmati. Chiuderebbe l'asimmetria tra i formati in modo strutturale, indipendentemente dalle scelte di ecosistema. Richiede un'estensione del profilo SD-JWT VC o di OpenID4VP per DC API.
3. **Proof of association tra credenziali (ARF Topic 18).** Una prova che le chiavi di PID e diploma risiedono nello stesso WSCA/WSCD fermerebbe ogni ricombinazione cross-holder, non solo questa variante. È la difesa più generale ma anche la più lontana: l'ARF ne fissa solo i requisiti (ACP\_01–ACP\_07), senza uno schema selezionato, preferibilmente a conoscenza zero.
4. **Attribute-based binding come mitigazione immediata lato RP.** Nell'attesa, l'RP vittima può chiedere attributi identificativi comuni (nome, data di nascita) anche nella seconda credenziale e confrontarli. Blocca il caso di titolari diversi, al prezzo di più dati rivelati e con il limite degli omonimi. È una toppa, non una soluzione.

Le prime due sono le più rilevanti per un contributo scientifico: la prima è operativa e proponibile subito a un ecosistema; la seconda identifica e corregge la causa strutturale a livello di protocollo.

## Questioni aperte e verifiche necessarie

Prima di presentare questo come un risultato, vanno confermati i punti seguenti. Finché restano aperti, l'analisi è plausibile ma non certificata.

- **Assenza del legame origine ↔ certificato per `x509_hash`.** Va confermato sul testo di OpenID4VP (Appendice A) e HAIP (§5.2 e §5.4) che, per il prefisso `x509_hash` in DC API, nessun controllo *normativo* leghi l'origine al certificato. L'analisi si basa sul fatto che §5.4 è un *MAY*.
- **Profilo di certificato ETSI.** Da controllare in ETSI TS 119 411-8 se il profilo del WRPAC vincola già l'origine o il dominio in un campo del certificato. Se un deployment esige che l'origine corrisponda a un SAN del WRPAC, l'attacco cade.
- **Comportamento reale dei wallet.** Verificare su implementazioni concrete (wallet di riferimento UE, wallet tedesco) se già applicano un controllo origine ↔ certificato anche in assenza di obbligo.
- **Analisi formale esistente.** OpenID4VP cita un'analisi formale di sicurezza dell'uso con DC API (riferimento `secanalysis.openid4vp.dc`). Va letta per capire se copre già la ricombinazione cross-holder e il channel binding del KB-JWT, o se li assume fuori modello.
- **Verifica empirica del channel binding.** Confermare, su una libreria reale, che un verificatore SD-JWT standard accetti un KB-JWT con `aud` corretto ma prodotto in una sessione di cifratura diversa — cioè che non esista un controllo implicito che leghi KB-JWT e chiave di risposta.
- **Modello del browser compromesso.** Precisare cosa significhi, in termini di piattaforma (Web vs Credential Manager Android), «il browser dichiara un'origine falsa», e quali difese della piattaforma (attestazione dell'app chiamante) lo rendano più o meno realistico.

Fonte primaria non letta direttamente: ISO/IEC 18013-5, §9.1.3 (struttura `DeviceAuthentication`); qui ci si è basati sulla sua riproduzione in OpenID4VP Appendice B.2.

## Riferimenti

- [OpenID for Verifiable Presentations 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html), Final del 9 luglio 2025. In particolare: [Appendice A (OpenID4VP over the DC API)](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-A), [Appendice B.2.6 (OpenID4VPDCAPIHandover)](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-B.2.6), [Appendice B.3.6 (KB-JWT, `aud`)](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#appendix-B.3.6), [§14.1 (replay)](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#section-14.1).
- [OpenID4VC High Assurance Interoperability Profile 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html), Final del 24 dicembre 2025. §5 (OpenID4VP), §5.2 (DC API), §5.4 (controllo origine ↔ certificato, facoltativo).
- [ETSI TS 119 472-2 V1.2.1](https://etsi.org/deliver/etsi_ts/119400_119499/11947202/01.02.01_60/ts_11947202v010201p.pdf), marzo 2026. Requisito OIDFVP-HAIP-API-03 (divieto delle richieste non firmate).
- [RFC 9901, Selective Disclosure for JSON Web Tokens](https://www.rfc-editor.org/rfc/rfc9901.html), novembre 2025. §4.3 (KB-JWT), §7.3 (verifica).
- EUDI Wallet Architecture and Reference Framework v3.0.0 (file di progetto `architecture-and-reference-framework-main-and-annexes.pdf`): §6.6.3.10 (combined presentation), Topic 18 (ACP\_01–ACP\_07).
- [Architettura del wallet tedesco, Wallet-Relying Party Authentication](https://bmi.usercontent.opencode.de/eudi-wallet/eidas-2.0-architekturkonzept/content/ecosystem-concepts/trust/wallet-relying-party-authentication/).
- Documento compagno: *Presentazione di credenziali multiple EUDI Wallet ↔ Relying Party secondo OpenID4VP 1.0* (stesso progetto), per il flusso completo e la variante DC API.

*Non letti direttamente:* ISO/IEC 18013-5 (a pagamento), l'analisi formale `secanalysis.openid4vp.dc` citata da OpenID4VP.
