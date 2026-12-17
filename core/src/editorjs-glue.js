// RustyWP visual editor glue (chunk 14): Editor.js surface over our
// block model. Server converts + sanitizes on save; this file only edits.
(function () {
  'use strict';
  var holder = document.getElementById('editorjs');
  if (!holder || typeof EditorJS === 'undefined') return; // fallback editor stays
  var modeInput = document.getElementById('editor-mode');
  var dataInput = document.getElementById('editorjs-json');
  var initialEl = document.getElementById('editorjs-initial');
  var rawWrap = document.getElementById('raw-wrap');
  var blockWrap = document.getElementById('block-editor');
  var ejsWrap = document.getElementById('editorjs-wrap');
  var form = holder.closest('form');
  var initial = { blocks: [] };
  try { initial = JSON.parse(initialEl.value || '{"blocks":[]}'); } catch (e) { /* keep empty */ }
  if (!initial.blocks || !initial.blocks.length) {
    initial = { blocks: [{ type: 'paragraph', data: { text: '' } }] };
  }
  function mediaOptions() {
    var sel = document.getElementById('media-options');
    var out = [];
    if (sel) for (var i = 1; i < sel.options.length; i++) {
      out.push({ url: sel.options[i].value, name: sel.options[i].textContent });
    }
    return out;
  }
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function field(labelText, input) {
    var wrap = el('label', 'ejs-field');
    wrap.appendChild(el('span', 'muted', labelText));
    wrap.appendChild(input);
    return wrap;
  }
  function textInput(value, placeholder) {
    var i = el('input'); i.type = 'text'; i.value = value || '';
    i.placeholder = placeholder || ''; return i;
  }
  // --- Custom tools: image (media picker), button, gallery, form, columns
  function RustyImage(args) { this.data = args.data || {}; }
  RustyImage.prototype.render = function () {
    var wrap = el('div', 'ejs-tool');
    this.url = textInput(this.data.url, '/uploads/photo.jpg or https://…');
    this.alt = textInput(this.data.alt, 'Alt text');
    this.caption = textInput(this.data.caption, 'Caption (optional)');
    var pick = el('select');
    pick.appendChild(new Option('Choose from media library…', ''));
    mediaOptions().forEach(function (m) { pick.appendChild(new Option(m.name, m.url)); });
    var self = this;
    pick.addEventListener('change', function () {
      if (pick.value) { self.url.value = pick.value; self.preview.src = pick.value; }
    });
    this.preview = el('img', 'ejs-preview');
    this.preview.alt = '';
    if (this.data.url) this.preview.src = this.data.url;
    this.url.addEventListener('change', function () { self.preview.src = self.url.value; });
    wrap.append(this.preview, field('Image URL', this.url), field('Pick from media', pick),
      field('Alt text', this.alt), field('Caption', this.caption));
    return wrap;
  };
  RustyImage.prototype.save = function () {
    return { url: this.url.value.trim(), alt: this.alt.value, caption: this.caption.value };
  };
  RustyImage.toolbox = { title: 'Image', icon: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/></svg>' };

  function RustyButton(args) { this.data = args.data || {}; }
  RustyButton.prototype.render = function () {
    var wrap = el('div', 'ejs-tool');
    this.text = textInput(this.data.text, 'Button label');
    this.url = textInput(this.data.url, 'https://… or /page');
    wrap.append(field('Button label', this.text), field('Link URL', this.url));
    return wrap;
  };
  RustyButton.prototype.save = function () {
    return { text: this.text.value, url: this.url.value.trim() };
  };
  RustyButton.toolbox = { title: 'Button', icon: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="8" width="20" height="8" rx="4"/><path d="M7 12h.01M11 12h6"/></svg>' };

  function RustyGallery(args) { this.data = args.data || {}; }
  RustyGallery.prototype.render = function () {
    var wrap = el('div', 'ejs-tool');
    this.urls = el('textarea'); this.urls.rows = 4;
    this.urls.placeholder = 'One image URL per line';
    this.urls.value = (this.data.images || []).map(function (i) { return i.url; }).join('\n');
    this.columns = el('select');
    [2, 3, 4].forEach(function (n) {
      var o = new Option(n + ' columns', String(n));
      if (Number(this.data.columns || 3) === n) o.selected = true;
      this.columns.appendChild(o);
    }, this);
    var pick = el('select');
    pick.appendChild(new Option('Add from media library…', ''));
    mediaOptions().forEach(function (m) { pick.appendChild(new Option(m.name, m.url)); });
    var self = this;
    pick.addEventListener('change', function () {
      if (pick.value) {
        self.urls.value = (self.urls.value ? self.urls.value + '\n' : '') + pick.value;
        pick.value = '';
      }
    });
    wrap.append(field('Gallery images (one URL per line)', this.urls),
      field('Add from media', pick), field('Columns', this.columns));
    return wrap;
  };
  RustyGallery.prototype.save = function () {
    var old = {};
    (this.data.images || []).forEach(function (i) { old[i.url] = i; });
    var images = this.urls.value.split('\n').map(function (u) { return u.trim(); })
      .filter(Boolean).slice(0, 24)
      .map(function (u) { return old[u] || { url: u, alt: '', caption: '' }; });
    return { columns: Number(this.columns.value), images: images };
  };
  RustyGallery.toolbox = { title: 'Gallery', icon: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18M9 21V9"/></svg>' };

  function RustyForm(args) { this.data = args.data || {}; }
  RustyForm.prototype.render = function () {
    var wrap = el('div', 'ejs-tool');
    this.slug = textInput(this.data.slug, 'form slug, e.g. contact');
    wrap.append(field('Form slug (Admin → Forms)', this.slug));
    return wrap;
  };
  RustyForm.prototype.save = function () { return { slug: this.slug.value.trim() }; };
  RustyForm.toolbox = { title: 'Form embed', icon: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><path d="M7 8h10M7 12h10M7 16h6"/></svg>' };

  function RustyColumns(args) { this.data = args.data || {}; }
  RustyColumns.prototype.render = function () {
    var wrap = el('div', 'ejs-tool');
    this.json = el('textarea'); this.json.rows = 6; this.json.spellcheck = false;
    this.json.value = JSON.stringify(this.data.columns || [[{ type: 'paragraph', text: 'Left' }],
      [{ type: 'paragraph', text: 'Right' }]], null, 1);
    wrap.append(field('Columns (block JSON per column — advanced)', this.json));
    return wrap;
  };
  RustyColumns.prototype.save = function () {
    try { return { columns: JSON.parse(this.json.value) }; }
    catch (e) { return { columns: this.data.columns || [] }; }
  };
  RustyColumns.toolbox = { title: 'Columns', icon: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><path d="M12 3v18"/></svg>' };

  var tools = {
    paragraph: { inlineToolbar: ['bold', 'italic', 'link', 'inlineCode', 'marker'] },
    header: { class: window.Header, inlineToolbar: ['bold', 'italic', 'link'],
      config: { levels: [2, 3, 4], defaultLevel: 2 } },
    list: { class: window.EditorjsList, inlineToolbar: ['bold', 'italic', 'link'] },
    quote: { class: window.Quote, inlineToolbar: ['bold', 'italic', 'link'] },
    code: window.CodeTool,
    delimiter: window.Delimiter,
    table: { class: window.Table, inlineToolbar: ['bold', 'italic', 'link'] },
    inlineCode: window.InlineCode,
    marker: window.Marker,
    rustyImage: RustyImage,
    rustyButton: RustyButton,
    rustyGallery: RustyGallery,
    rustyForm: RustyForm,
    rustyColumns: RustyColumns
  };
  Object.keys(tools).forEach(function (k) {
    var t = tools[k];
    if (t && typeof t === 'object' && !t.class && k !== 'paragraph') delete tools[k];
    if (typeof t === 'undefined') delete tools[k];
  });

  var editor = new EditorJS({
    holder: holder,
    data: initial,
    tools: tools,
    placeholder: 'Tell your story…  ( + or / for blocks )',
    autofocus: false
  });

  function setMode(mode) {
    modeInput.value = mode;
    ejsWrap.hidden = mode !== 'editorjs';
    rawWrap.hidden = mode !== 'raw';
    if (blockWrap) blockWrap.hidden = true;
    document.getElementById('tab-visual').classList.toggle('active', mode === 'editorjs');
    document.getElementById('tab-raw').classList.toggle('active', mode === 'raw');
  }
  document.getElementById('tab-visual').addEventListener('click', function () {
    if (modeInput.value === 'raw' &&
        !window.confirm('Switch back to visual? Unsaved raw HTML edits will be lost.')) return;
    setMode('editorjs');
  });
  document.getElementById('tab-raw').addEventListener('click', function () { setMode('raw'); });
  setMode('editorjs');

  var submitting = false;
  form.addEventListener('submit', function (ev) {
    if (modeInput.value !== 'editorjs' || submitting) return;
    ev.preventDefault();
    editor.save().then(function (data) {
      dataInput.value = JSON.stringify(data);
      submitting = true;
      form.submit();
    }).catch(function () {
      window.alert('The editor could not save its blocks. Your raw HTML was kept instead.');
      modeInput.value = 'raw';
      submitting = true;
      form.submit();
    });
  });
})();
