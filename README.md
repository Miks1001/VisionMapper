# VisionMapper CCTV Pro v3 — registracija firme, email i timovi
Verzija 3 zadržava postojeći dashboard, kamere, NVR, topologiju, plan objekata, naloge, magacin, ugovore i Supabase backend. Dodaje odvojene firme, email registraciju i pozive, timove i upravljanje ulogama.

## A. Ako već koristiš v2 (najvjerovatnije)
1. Sačuvaj rezervnu kopiju postojeće Supabase baze i svog .env fajla. Zaustavi stari Node server.
2. U Supabase SQL Editor otvori **05_companies_teams.sql** iz foldera supabase i pokreni ga. Ne pokreći ponovo 01_schema.sql i ne briši tabele. Migracija u jednoj transakciji dodaje company_id na postojeće tabele i sve prethodne aktivne naloge i podatke smješta u jednu firmu (podrazumijevano "Moja firma"). Ako želiš drugi naziv, prije Run izmijeni samo legacy_name u skripti. Stari admin ostaje admin. Stari tehničari i viewer nalozi ostaju aktivni. Pending nalozi bez firme ostaju bez pristupa. Ako baza ima podatke, ali nema administratora, prvo postavi prvog admina prema starom 02_first_admin.sql.
3. Pokreni 06_verify_teams.sql za provjeru (RLS=true, direktni write=false, stara aktivacija=false).
4. Raspakuj novi ZIP i kopiraj postojeći .env u novi folder. Dodaj APP_URL (vidi ispod). Podesi Auth email (korak C).
5. Pokreni npm start. Prijavi se starim admin nalogom. U meniju Timovi i Korisnici sada kreiraš timove i pozivaš članove.

## B. Ako koristiš potpuno novi Supabase projekat
1. SQL Editor: pokreni 01_schema.sql, zatim 05_companies_teams.sql. **Nikada ponovo ne pokreći 01 nakon 05**, jer je to stara jednofirmska konfiguracija. 02_first_admin.sql je samo za migraciju stare baze; ne pokretati za novu registraciju firme.
2. Podesi Auth email i .env prema koraku C.
3. Pokreni npm start i na login stranici klikni Registruj firmu.
4. Unesi naziv firme, ime, email i lozinku od najmanje 12 znakova. Otvori Supabase potvrdu emaila, pa se prijavi. Tada backend pokreće vm_register_company i prvi korisnik postaje admin ISKLJUČIVO svoje nove firme.
5. Kreiraj tim i pozovi tehničara ili viewer-a.

## C. Podešavanje Supabase Auth-a i .env (obavezno)
U Authentication > Sign In / Providers (Email) omogući Email i **Allow new users to sign up**. Uključi **Confirm Email**. Isključi anonymous sign-ins. U Authentication > URL Configuration:
- Site URL: http://localhost:3000
- Redirect URLs: http://localhost:3000/ (tačno URL sa završnim slashom).
Za produkciju koristi stvarni HTTPS URL, i podesi APP_URL na isti origin. U Email Templates zadrži standardni Supabase ConfirmationURL link za Confirm signup i Invite user. Aplikacija koristi implicitni redirect sa tokenom u fragmentu; fragment se odmah uklanja iz URL-a. Za invite se pristupni token šalje same-origin backendu isključivo da provjeri identitet, postavi lozinku i aktivira poziv, zatim se odbacuje. Signup potvrda vraća na login.
Za slanje emailova zaposlenima koji nisu članovi Supabase organizacije, u praksi je potreban sopstveni SMTP; u Authentication > Email / SMTP Settings uključi Custom SMTP i podesi provider koji koristiš. Supabase ugrađeni mail servis ima ograničenja (pogledaj zvaničnu dokumentaciju ispod). Ne isključuj potvrdu emaila kao workaround. Sa localhost linkovima pozvani korisnik mora imati pristup aplikaciji na toj adresi; za stvarne zaposlene na drugim računarima postavi javni ili interni dostupni HTTPS URL.

U korijenu projekta napravi .env (kopiraj .env.example):
```env
SUPABASE_URL=https://TVOJ_PROJECT_REF.supabase.co
SUPABASE_PUBLISHABLE_KEY=sb_publishable_TVOJ_KLJUC
SUPABASE_SECRET_KEY=sb_secret_TVOJ_KLJUC
APP_URL=http://localhost:3000
HOST=127.0.0.1
PORT=3000
SECURE_COOKIE=0
```
Secret je potreban za slanje email poziva i aktiviranje pozvanih članova. Ne ide u frontend. Stari ključevi SUPABASE_ANON_KEY / SUPABASE_SERVICE_ROLE_KEY su podržani ako umjesto novih koristiš njih i ukloniš placeholder novih. Za start potreban Node >=22.13, bez npm zavisnosti. `npm start` ili `npm run dev`. 

## D. Rad sa timovima
1. Admin: Timovi → Novi tim (npr. Instalacija, Servis, Mreža).
2. Korisnici → Pozovi korisnika. Unesi ime, email, ulogu (tech/viewer) i opcione timove. Supabase šalje email poziv. Član klikne link, potvrdi email i sam postavlja lozinku. Dok poziv nije prihvaćen njegov profil nema operativni pristup.
3. Korisnici → Uredi: izmijeni role Tehničar / Viewer i izaberi više timova. Admin se ne može pretvoriti u tehničara ili viewer-a kroz aplikaciju. Ni tehničar ni viewer ne mogu pozivati zaposlene, dodavati ili brisati timove, mijenjati role ili članstvo.
4. Timovi → Članovi: dodaj ili ukloni postojećeg zaposlenog iz odabranog tima. Brisanje tima ne briše zaposlene.
5. Član jednog tima može biti član drugih timova iste firme. Timovi su organizacione grupe, ne posebne dozvole nad objektima. Tehničar vidi operativne podatke svoje firme i mijenja tehničke module, viewer samo čita. Druga firma nikad nije izbor niti se ime firme koristi kao lozinka za pridruživanje.

## E. Ograničenja i provjera
- Postojeći v2 nalozi i podaci su odvojeni kao jedna firma; novi korisnik sa drugim potvrđenim emailom kreira novu firmu. Ako je v2 baza sadržala više stvarnih firmi, migracija ih ne može automatski razvrstati. Prije produkcije ih razdvoji ručno.
- Novi Supabase Auth korisnik bez admin poziva ne može se sam dodati postojećoj firmi. Registracija kreira novu firmu.
- Poziv na već potvrđen email koji se koristi u drugoj firmi može vratiti Auth grešku; v3 jedan nalog vezuje za jednu firmu.
- Ako je Auth poziv poslan, ali RPC dodjela nije uspjela, profil ostaje bez pristupa. Provjeri 05, secret key i email. Ne dodjeljuj korisnika naslijepo drugoj firmi. Ako je poziv istekao, admin šalje ponovni poziv kroz Supabase Dashboard za već povezani nalog (ili provjeri Auth Users), ne mijenjaj pripadnost firme.
- Ako je lozinka postavljena, a aktivacija poziva prekinuta, ponovna prijava potvrđenim emailom i lozinkom završava aktivaciju (secret mora biti podešen).
- Ako mail ne stiže, provjeri Spam, Auth logs, SMTP i rate limits. Aplikacija ne šalje email direktno — to radi Supabase.
- Test adaptera: npm test. Mock test provjerava API registraciju, aktivaciju, uloge, pozive, izmjenu članstva, pristup server secret-u. SQL migracija nije izvršena na stvarnoj Supabase bazi i nije izvršen browser end-to-end test.
- Obavezna provjera u stvarnom projektu: registruj dvije firme sa različitim emailovima, kreiraj različite klijente, provjeri da svaki admin vidi samo svoju firmu, pozovi tehničara, promijeni mu ulogu u viewer i provjeri da više ne može mijenjati podatke. Provjeri direktne REST zahtjeve uz dva različita Auth tokena. Ne koristi stvarne podatke dok ne završiš provjere.
- Status kamera je ručno evidentiran. Nema live video/ONVIF i nema klijentske izolacije unutar firme. Node sesije su u memoriji; nakon restarta je ponovna prijava. Za produkciju koristi HTTPS, SECURE_COOKIE=1, dostupni host, backup i bezbjednosni pregled.

Zvanična dokumentacija:
https://supabase.com/docs/guides/auth/users
https://supabase.com/docs/guides/auth/redirect-urls
https://supabase.com/docs/guides/auth/auth-smtp
https://supabase.com/docs/guides/auth/general-configuration
