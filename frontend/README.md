# CyberDNA Frontend

Static dashboard for CyberDNA.

The API base URL is configured in `index.html`:

```js
const API = window.CYBERDNA_API || "https://cyberdna-api.onrender.com";
```

Deploy this directory as a Vercel project. If you choose a different Render service name, replace the fallback URL with the actual Render URL.
