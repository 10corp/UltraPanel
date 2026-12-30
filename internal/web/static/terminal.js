// CSP-safe browser WebSocket client for UltraPanel Web Container Terminal.
(() => {
  'use strict';

  function initTerminal() {
    const root = document.getElementById('terminal-app');
    if (!root || root.dataset.init === '1') return;
    root.dataset.init = '1';

    const screen = document.getElementById('term-screen');
    const statusEl = document.getElementById('term-status');
    const cmdForm = document.getElementById('term-form');
    const cmdInput = document.getElementById('term-cmd');
    const btnConn = document.getElementById('term-connect');
    const btnDisc = document.getElementById('term-disconnect');
    const btnClear = document.getElementById('term-clear');

    const path = root.dataset.wsUrl;
    if (!path) return;
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsURL = proto + '//' + location.host + path;

    let ws = null;
    const appendOut = (text) => {
      if (!screen) return;
      screen.textContent += text;
      if (screen.textContent.length > 200000) {
        screen.textContent = screen.textContent.slice(-150000);
      }
      screen.scrollTop = screen.scrollHeight;
    };
    const setStatus = (txt) => {
      if (statusEl) statusEl.textContent = txt;
    };

    const connect = () => {
      if (ws && ws.readyState <= WebSocket.OPEN) return;
      setStatus('connecting...');
      ws = new WebSocket(wsURL);
      ws.onopen = () => {
        setStatus('connected');
        if (btnConn) btnConn.disabled = true;
        if (btnDisc) btnDisc.disabled = false;
        if (screen) screen.focus();
      };
      ws.onmessage = (ev) => {
        if (typeof ev.data === 'string') {
          appendOut(ev.data);
        }
      };
      ws.onclose = () => {
        setStatus('disconnected');
        if (btnConn) btnConn.disabled = false;
        if (btnDisc) btnDisc.disabled = true;
        ws = null;
      };
      ws.onerror = () => {
        setStatus('error');
      };
    };

    const disconnect = () => {
      if (ws) {
        ws.close();
        ws = null;
      }
    };

    if (screen) {
      screen.addEventListener('keydown', (e) => {
        if (!ws || ws.readyState !== WebSocket.OPEN) return;
        if (e.metaKey) return;
        let data = '';
        if (e.ctrlKey && e.key.length === 1) {
          const code = e.key.toUpperCase().charCodeAt(0) - 64;
          if (code >= 1 && code <= 26) data = String.fromCharCode(code);
        } else if (e.key === 'Enter') {
          data = '\n';
        } else if (e.key === 'Backspace') {
          data = '\x7f';
        } else if (e.key === 'Tab') {
          data = '\t';
        } else if (e.key === 'Escape') {
          data = '\x1b';
        } else if (e.key === 'ArrowUp') {
          data = '\x1b[A';
        } else if (e.key === 'ArrowDown') {
          data = '\x1b[B';
        } else if (e.key === 'ArrowRight') {
          data = '\x1b[C';
        } else if (e.key === 'ArrowLeft') {
          data = '\x1b[D';
        } else if (e.key.length === 1) {
          data = e.key;
        }
        if (data) {
          e.preventDefault();
          ws.send(data);
        }
      });
    }

    if (cmdForm && cmdInput) {
      cmdForm.addEventListener('submit', (e) => {
        e.preventDefault();
        if (!ws || ws.readyState !== WebSocket.OPEN) connect();
        const line = cmdInput.value;
        cmdInput.value = '';
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(line + '\n');
        }
      });
    }
    if (btnConn) btnConn.addEventListener('click', connect);
    if (btnDisc) btnDisc.addEventListener('click', disconnect);
    if (btnClear && screen) btnClear.addEventListener('click', () => { screen.textContent = ''; });

    document.addEventListener('htmx:beforeSwap', disconnect, { once: true });
    window.addEventListener('beforeunload', disconnect, { once: true });
    connect();
  }

  document.addEventListener('DOMContentLoaded', initTerminal);
  document.addEventListener('htmx:afterSwap', initTerminal);
})();
