// Signs the player in with the Game OS launcher account (read by main.js) before any page script runs.
// The launcher's current account always wins, so the game, its ownership check and cloud saves match the launcher.
const { ipcRenderer } = require('electron');

try {
    const session = ipcRenderer.sendSync('gameos-session');
    if (session && session.username) {
        let stored = null;
        try { stored = JSON.parse(localStorage.getItem('gameOSUser') || sessionStorage.getItem('gameOSUser') || 'null'); } catch (_) { /* ignore */ }
        if (!stored || String(stored.username || '').toLowerCase() !== session.username.toLowerCase()) {
            sessionStorage.removeItem('gameOSUser');
            localStorage.setItem('gameOSUser', JSON.stringify({
                username: session.username,
                email: session.email || '',
                loginTime: new Date().toISOString()
            }));
        }
    }
} catch (_) { /* fall back to the normal sign-in page */ }
