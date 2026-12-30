// UltraPanel File Manager enhancements: Drag & Drop Upload, Syntax-Highlighted Code Editor,
// Interactive Chmod Matrix, and Select-All (CSP-safe, zero inline scripts/styles, zero innerHTML).
(() => {
  const KEYWORDS = {
    php: new Set([
      'abstract','and','array','as','break','callable','case','catch','class','clone','const','continue',
      'declare','default','do','echo','else','elseif','empty','enddeclare','endfor','endforeach','endif',
      'endswitch','endwhile','enum','eval','exit','extends','false','final','finally','fn','for','foreach',
      'function','global','goto','if','implements','include','include_once','instanceof','insteadof',
      'interface','isset','list','match','namespace','new','null','or','print','private','protected',
      'public','readonly','require','require_once','return','static','switch','throw','trait','true',
      'try','unset','use','var','while','xor','yield'
    ]),
    js: new Set([
      'async','await','break','case','catch','class','const','continue','debugger','default','delete','do',
      'else','export','extends','false','finally','for','from','function','if','import','in','instanceof',
      'let','new','null','of','return','static','super','switch','this','throw','true','try','typeof',
      'undefined','var','void','while','with','yield'
    ]),
    sql: new Set([
      'add','all','alter','and','as','asc','between','by','case','check','column','constraint','create',
      'database','default','delete','desc','distinct','drop','else','end','exists','explain','false',
      'foreign','from','grant','group','having','if','in','index','inner','insert','into','is','join',
      'key','left','like','limit','not','null','on','or','order','outer','primary','references','replace',
      'right','select','set','show','table','then','true','truncate','union','unique','update','values',
      'view','when','where'
    ]),
    sh: new Set([
      'case','do','done','elif','else','esac','export','fi','for','function','if','in','local',
      'readonly','return','select','then','until','while'
    ]),
    css: new Set([
      'important','inherit','initial','unset','auto','none','block','flex','grid','inline','inline-block',
      'relative','absolute','fixed','sticky','solid','dashed','transparent'
    ]),
    json: new Set(['true','false','null']),
    yaml: new Set(['true','false','null','yes','no','on','off'])
  };

  function appendToken(parent, text, cls) {
    if (!text) return;
    if (!cls) {
      parent.appendChild(document.createTextNode(text));
      return;
    }
    const span = document.createElement('span');
    span.className = cls;
    span.textContent = text;
    parent.appendChild(span);
  }

  function tokenizeLine(line, lang, state) {
    const out = document.createDocumentFragment();
    if (lang === 'text') {
      out.appendChild(document.createTextNode(line));
      return out;
    }
    let i = 0;
    const n = line.length;
    const kwSet = KEYWORDS[lang];

    while (i < n) {
      if (state.inBlockComment) {
        const endTok = lang === 'html' ? '-->' : '*/';
        const endIdx = line.indexOf(endTok, i);
        if (endIdx === -1) {
          appendToken(out, line.slice(i), 'tok-com');
          return out;
        }
        appendToken(out, line.slice(i, endIdx + endTok.length), 'tok-com');
        i = endIdx + endTok.length;
        state.inBlockComment = false;
        continue;
      }

      const ch = line[i];
      const next = line[i + 1] || '';

      // HTML / XML tags & comments
      if (lang === 'html') {
        if (line.startsWith('<!--', i)) {
          const endIdx = line.indexOf('-->', i + 4);
          if (endIdx === -1) {
            appendToken(out, line.slice(i), 'tok-com');
            state.inBlockComment = true;
            return out;
          }
          appendToken(out, line.slice(i, endIdx + 3), 'tok-com');
          i = endIdx + 3;
          continue;
        }
        if (ch === '<') {
          let j = i + 1;
          while (j < n && line[j] !== '>' && !/\s/.test(line[j])) j++;
          appendToken(out, line.slice(i, j), 'tok-tag');
          i = j;
          continue;
        }
        if (ch === '>') {
          appendToken(out, '>', 'tok-tag');
          i++;
          continue;
        }
      }

      // Block comment /* ... */
      if ((lang === 'php' || lang === 'js' || lang === 'css' || lang === 'sql') && ch === '/' && next === '*') {
        const endIdx = line.indexOf('*/', i + 2);
        if (endIdx === -1) {
          appendToken(out, line.slice(i), 'tok-com');
          state.inBlockComment = true;
          return out;
        }
        appendToken(out, line.slice(i, endIdx + 2), 'tok-com');
        i = endIdx + 2;
        continue;
      }

      // Single-line comments
      if (
        ((lang === 'php' || lang === 'js' || lang === 'css') && ch === '/' && next === '/') ||
        ((lang === 'php' || lang === 'sh' || lang === 'ini' || lang === 'yaml') && ch === '#') ||
        (lang === 'ini' && ch === ';') ||
        (lang === 'sql' && ch === '-' && next === '-')
      ) {
        appendToken(out, line.slice(i), 'tok-com');
        return out;
      }

      // PHP open/close tags
      if (lang === 'php' && line.startsWith('<?php', i)) {
        appendToken(out, '<?php', 'tok-tag');
        i += 5;
        continue;
      }
      if (lang === 'php' && (line.startsWith('<?=', i) || line.startsWith('<?', i) || line.startsWith('?>', i))) {
        appendToken(out, line.slice(i, i + (line[i + 2] === '=' ? 3 : 2)), 'tok-tag');
        i += line[i + 2] === '=' ? 3 : 2;
        continue;
      }

      // INI / Conf sections [section]
      if (lang === 'ini' && ch === '[' && line.trimStart()[0] === '[') {
        const endIdx = line.indexOf(']', i);
        if (endIdx !== -1) {
          appendToken(out, line.slice(i, endIdx + 1), 'tok-tag');
          i = endIdx + 1;
          continue;
        }
      }

      // Strings
      if (ch === '"' || ch === '\'' || (lang === 'js' && ch === '`')) {
        const quote = ch;
        let j = i + 1;
        while (j < n) {
          if (line[j] === '\\' && j + 1 < n) {
            j += 2;
            continue;
          }
          if (line[j] === quote) {
            j++;
            break;
          }
          j++;
        }
        appendToken(out, line.slice(i, j), 'tok-str');
        i = j;
        continue;
      }

      // PHP / shell variables ($name)
      if ((lang === 'php' || lang === 'sh') && ch === '$' && /[A-Za-z_{]/.test(next)) {
        let j = i + 1;
        while (j < n && /[A-Za-z0-9_}]/.test(line[j])) j++;
        appendToken(out, line.slice(i, j), 'tok-var');
        i = j;
        continue;
      }

      // Markdown headings
      if (lang === 'md' && i === 0 && ch === '#') {
        appendToken(out, line, 'tok-kw');
        return out;
      }

      // Numbers / CSS hex colors
      if (/[0-9]/.test(ch) || (lang === 'css' && ch === '#' && /[0-9a-fA-F]/.test(next))) {
        let j = i + 1;
        while (j < n && /[0-9a-fA-FxX._]/.test(line[j])) j++;
        appendToken(out, line.slice(i, j), 'tok-num');
        i = j;
        continue;
      }

      // Identifiers / keywords
      if (/[A-Za-z_.-]/.test(ch) && /[A-Za-z_]/.test(ch)) {
        let j = i + 1;
        while (j < n && /[A-Za-z0-9_-]/.test(line[j])) j++;
        const word = line.slice(i, j);
        const lower = word.toLowerCase();
        if (lang === 'json' && ch === '"') {
          appendToken(out, word, null);
        } else if (kwSet && kwSet.has(lang === 'sql' || lang === 'yaml' ? lower : word)) {
          appendToken(out, word, 'tok-kw');
        } else if (lang === 'ini' && i === 0 && line.indexOf('=', j) !== -1) {
          appendToken(out, word, 'tok-attr');
        } else if (lang === 'yaml' && line[j] === ':') {
          appendToken(out, word, 'tok-attr');
        } else if (lang === 'css' && line[j] === ':') {
          appendToken(out, word, 'tok-attr');
        } else {
          appendToken(out, word, null);
        }
        i = j;
        continue;
      }

      let j = i + 1;
      while (j < n && !/[A-Za-z0-9_"'`<>/#$;[\]\n]/.test(line[j])) j++;
      appendToken(out, line.slice(i, j), null);
      i = j;
    }
    return out;
  }

  function renderHighlight(ta, codeEl, gutterEl, statsEl, lang) {
    const val = ta.value;
    const lines = val.split('\n');
    const frag = document.createDocumentFragment();
    const state = { inBlockComment: false };
    for (let idx = 0; idx < lines.length; idx++) {
      frag.appendChild(tokenizeLine(lines[idx], lang, state));
      frag.appendChild(document.createTextNode('\n'));
    }
    codeEl.replaceChildren(frag);

    if (gutterEl) {
      const nums = new Array(lines.length);
      for (let i = 0; i < lines.length; i++) nums[i] = String(i + 1);
      gutterEl.textContent = nums.join('\n');
    }
    if (statsEl) {
      statsEl.textContent = 'Lines: ' + lines.length + ' · Chars: ' + val.length;
    }
  }

  function initCodeEditors() {
    document.querySelectorAll('[data-code-editor]').forEach((root) => {
      if (root.dataset.ready === '1') return;
      root.dataset.ready = '1';

      const ta = root.querySelector('[data-editor-input]');
      const codeEl = root.querySelector('[data-editor-highlight]');
      const preEl = codeEl ? codeEl.parentElement : null;
      const gutterEl = root.querySelector('[data-editor-gutter]');
      const statsEl = root.querySelector('[data-editor-stats]');
      const langSel = root.querySelector('[data-editor-lang]');
      if (!ta || !codeEl || !preEl) return;

      let lang = (root.dataset.lang || 'text').toLowerCase();
      if (langSel) {
        langSel.value = lang;
        langSel.addEventListener('change', () => {
          lang = langSel.value || 'text';
          renderHighlight(ta, codeEl, gutterEl, statsEl, lang);
        });
      }

      const syncScroll = () => {
        preEl.scrollTop = ta.scrollTop;
        preEl.scrollLeft = ta.scrollLeft;
        if (gutterEl) gutterEl.scrollTop = ta.scrollTop;
      };

      const refresh = () => {
        renderHighlight(ta, codeEl, gutterEl, statsEl, lang);
        syncScroll();
      };

      ta.addEventListener('input', refresh);
      ta.addEventListener('scroll', syncScroll);
      ta.addEventListener('keydown', (e) => {
        if (e.key === 'Tab') {
          e.preventDefault();
          const start = ta.selectionStart;
          const end = ta.selectionEnd;
          ta.setRangeText('  ', start, end, 'end');
          refresh();
          return;
        }
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
          e.preventDefault();
          const form = ta.form;
          if (form) form.requestSubmit();
        }
      });

      refresh();
    });
  }

  function initDropzones() {
    document.querySelectorAll('[data-upload-form]').forEach((form) => {
      if (form.dataset.dropReady === '1') return;
      form.dataset.dropReady = '1';

      const zone = form.querySelector('[data-dropzone]');
      const input = form.querySelector('input[type="file"]');
      const status = form.querySelector('[data-drop-status]');
      if (!zone || !input) return;

      const updateStatus = (files) => {
        if (!status) return;
        if (!files || !files.length) {
          status.textContent = 'Drag & drop files here, or click to select files (max 32 MiB).';
          return;
        }
        const names = Array.from(files).map((f) => f.name).slice(0, 5);
        const extra = files.length > 5 ? ' (+' + (files.length - 5) + ' more)' : '';
        status.textContent = files.length + ' file(s) ready: ' + names.join(', ') + extra;
      };

      zone.addEventListener('click', (e) => {
        if (e.target !== input) input.click();
      });

      input.addEventListener('change', () => updateStatus(input.files));

      ['dragenter', 'dragover'].forEach((ev) => {
        zone.addEventListener(ev, (e) => {
          e.preventDefault();
          e.stopPropagation();
          zone.classList.add('is-dragover');
        });
      });
      ['dragleave', 'drop'].forEach((ev) => {
        zone.addEventListener(ev, (e) => {
          e.preventDefault();
          e.stopPropagation();
          if (ev === 'dragleave' && zone.contains(e.relatedTarget)) return;
          zone.classList.remove('is-dragover');
        });
      });

      zone.addEventListener('drop', (e) => {
        const dt = e.dataTransfer;
        if (!dt || !dt.files || !dt.files.length) return;
        try {
          input.files = dt.files;
        } catch { /* fallback to FormData append */ }
        updateStatus(dt.files);
        if (status) status.textContent = 'Uploading ' + dt.files.length + ' file(s)...';

        const fd = new FormData(form);
        fd.delete('file');
        Array.from(dt.files).forEach((f) => fd.append('file', f));
        const csrfInput = form.querySelector('input[name="csrf_token"]');
        const headers = csrfInput ? { 'X-CSRF-Token': csrfInput.value } : {};

        fetch(form.action, { method: 'POST', body: fd, headers, credentials: 'same-origin' })
          .then((resp) => resp.text())
          .then((html) => {
            const doc = new DOMParser().parseFromString(html, 'text/html');
            const newMain = doc.querySelector('main#main');
            const curMain = document.querySelector('main#main');
            if (newMain && curMain) {
              curMain.replaceWith(newMain);
              if (window.htmx && typeof window.htmx.process === 'function') {
                window.htmx.process(newMain);
              }
              initAll();
            } else {
              window.location.reload();
            }
          })
          .catch(() => {
            if (status) status.textContent = 'Drop upload failed — try clicking Upload below.';
          });
      });
    });
  }

  function initChmodMatrix() {
    document.querySelectorAll('[data-chmod-editor]').forEach((box) => {
      if (box.dataset.ready === '1') return;
      box.dataset.ready = '1';

      const modeInput = box.querySelector('[data-chmod-input]');
      const checks = Array.from(box.querySelectorAll('[data-chmod-bit]'));
      if (!modeInput || !checks.length) return;

      const syncFromInput = () => {
        const val = parseInt((modeInput.value || '').trim(), 8);
        if (Number.isNaN(val) || val < 0 || val > 0o777) return;
        checks.forEach((c) => {
          const bit = parseInt(c.dataset.chmodBit || '0', 8);
          c.checked = (val & bit) !== 0;
        });
      };

      const syncFromChecks = () => {
        let sum = 0;
        checks.forEach((c) => {
          if (c.checked) sum |= parseInt(c.dataset.chmodBit || '0', 8);
        });
        modeInput.value = '0' + sum.toString(8).padStart(3, '0');
      };

      modeInput.addEventListener('input', syncFromInput);
      checks.forEach((c) => c.addEventListener('change', syncFromChecks));
      syncFromInput();
    });
  }

  function initSelectAll() {
    document.querySelectorAll('[data-select-all]').forEach((master) => {
      if (master.dataset.ready === '1') return;
      master.dataset.ready = '1';
      master.addEventListener('change', () => {
        const form = master.closest('form');
        if (!form) return;
        form.querySelectorAll('input[name="selected"]').forEach((cb) => {
          cb.checked = master.checked;
        });
      });
    });
  }

  function initAll() {
    initCodeEditors();
    initDropzones();
    initChmodMatrix();
    initSelectAll();
  }

  document.addEventListener('DOMContentLoaded', initAll);
  document.addEventListener('htmx:afterSwap', initAll);
})();
