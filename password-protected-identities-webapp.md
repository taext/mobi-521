# Designidé: Password-protected identities i webapp'en

Status: Forslag, ikke implementeret.

## Formål

Webapp'en skal kunne åbne passphrase-beskyttede identity-filer fra CLI'en og bruge dem til decrypt og sign. Senere kan den også tilbyde download af beskyttede identities. Alt foregår lokalt i browseren uden backend.

## Første version

- Brugeren vælger en identity-fil i decrypt- eller sign-flowet.
- App'en genkender det eksisterende `mobi521-protected-identity/v1`-format og beder om passphrase.
- Identity låses op i hukommelsen og bruges til den ønskede operation.
- Forkert passphrase eller beskadiget fil giver en forståelig fejl og mulighed for at prøve igen.
- Eksisterende input af rå private keys bevares. Import bør også understøtte almindelige, ubeskyttede identity-filer.

## Implementering

Krypteringslogikken findes allerede i `crates/cli/src/protected_identity.rs`. Flyt format, parsing, kryptering og dekryptering til et fælles Rust-modul, som CLI og WASM kan bruge. Terminaldialog, Pinentry og filskrivning bliver i CLI'en.

Udvid `crates/wasm/src/lib.rs` med den nødvendige identity-understøttelse, og tilføj filvalg og passphrase-dialog i `web/index.html`. Hold så vidt muligt den oplåste private key i Rust/WASM frem for at returnere den som en JavaScript-streng.

Bevar CLI-formatet uændret: Argon2id med 64 MiB hukommelse, tre gennemløb og parallelismeparameter 4 samt XChaCha20-Poly1305. Kør den tunge oplåsning i en Web Worker, så brugerfladen forbliver responsiv. WASM-kompatibilitet og ydelse, især på mobil, skal verificeres.

Passphrase og oplåst nøgle må ikke gemmes i localStorage eller anden vedvarende browserlagring. Ryd input og frigiv følsomme værdier efter brug; undgå at love sikker sletning af JavaScript-strenge. Første version kan bede om passphrase per operation frem for at indføre sessionsbaseret oplåsning.

## Senere udvidelse

Tilføj passwordbeskyttet eksport under “Download identity file”, med passphrase og bekræftelse. Eksporten skal kunne åbnes af CLI'en. Private QR-koder og key card PDF'er indeholder fortsat den rå private key; UI'et skal gøre dette tydeligt, hvis disse eksportformer tilbydes sammen med passwordbeskyttet download.

## Verifikation

- CLI-beskyttet identity kan bruges til decrypt og sign i browseren.
- Browserbeskyttet identity kan åbnes af CLI'en, når beskyttet eksport tilføjes.
- Forkert passphrase, ændret ciphertext, afkortet fil og ukendt formatversion håndteres korrekt.
- Rå keys og almindelige identity-filer virker fortsat.
- Mål oplåsningstid og hukommelsesforbrug i desktop- og mobilbrowser, og kontrollér at UI'et ikke blokerer.

## Groft omfang

Anslået 1–2 arbejdsdage for import og oplåsning til decrypt/sign, og 2–4 arbejdsdage samlet med beskyttet eksport, UI og browser-/mobiltests. Estimatet er baseret på kodegennemgang; Argon2 i WASM er endnu ikke afprøvet.
