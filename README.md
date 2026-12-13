# acces

Înregistrare și sesiune, fără dependențe externe.

Parola se ține ca hash scrypt, cu salt aleator. Comparația folosește `timingSafeEqual`. Tokenul de sesiune nu se salvează în clar: în baza de date ajunge doar hash-ul. După 5 parole greșite, emailul este blocat 15 minute. Sesiunea expiră după 7 zile.

```bash
npm test
```

Node.js 22. Nu este un sistem de login pentru producție: lipsește resetarea parolei, verificarea emailului și rotația cheilor.
