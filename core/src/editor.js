// Block editor JS (chunk 9, rich text + inserter chunk 13): vanilla, no
// deps, CSP-safe external file served at /admin-editor.js.
// State = blocks array; hidden #blocks-json is the submit payload;
// #raw-content stays as the no-JS / corruption fallback.
// Paragraph/heading/quote/list text is rich text: the toolbar wraps the
// textarea selection in <strong>/<em>/<a href="safe">, which the server
// keeps via blocks::sanitize_inline (everything else is escaped there).
(function(){
// Chunk 14: Editor.js is the visual editor; this stays as fallback only.
if(typeof EditorJS!=='undefined')return;
var mode=document.getElementById('editor-mode'),hidden=document.getElementById('blocks-json'),
raw=document.getElementById('raw-content'),wrap=document.getElementById('block-editor'),
rawWrap=document.getElementById('raw-wrap'),list=document.getElementById('blocks');
if(!mode||!hidden||!raw||!wrap||!list)return;
var blocks=[];
try{blocks=JSON.parse(hidden.value||'[]');}catch(e){blocks=[];}
if(!Array.isArray(blocks)||!blocks.length)blocks=[{type:'paragraph',text:raw.value||''}];
var rawAtToggle=null;
var BLOCK_TYPES=[['paragraph','Paragraph'],['heading','Heading'],['image','Image'],
  ['list','List'],['quote','Quote'],['code','Code'],['button','Button'],
  ['columns','Columns'],['form','Form embed'],['gallery','Gallery']];
function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}
function sync(){hidden.value=JSON.stringify(blocks);
  // Raw fallback mirrors the rich text; the server sanitizes it on save.
  raw.value=blocks.map(function(b){
    if(b.type==='heading')return '<h'+(b.level||2)+'>'+(b.text||'')+'</h'+(b.level||2)+'>';
    if(b.type==='quote')return '<blockquote><p>'+(b.text||'')+'</p></blockquote>';
    if(b.type==='list'){var t=b.ordered?'ol':'ul';
      return '<'+t+'>'+(b.items||[]).map(function(i){return '<li>'+i+'</li>';}).join('')+'</'+t+'>';}
    if(b.type==='code')return '<pre><code>'+esc(b.text||'')+'</code></pre>';
    return b.text?'<p>'+b.text+'</p>':'';
  }).join('\n');}
function el(tag,text){var e=document.createElement(tag);if(text)e.textContent=text;return e;}
function field(label,input){var w=el('div');var l=el('label',label);l.appendChild(input);w.appendChild(l);return w;}
function textInput(val,on){var i=el('input');i.value=val||'';i.addEventListener('input',function(){on(i.value);sync();});return i;}
function textArea(val,rows,on){var i=el('textarea');i.rows=rows;i.value=val||'';
  i.addEventListener('input',function(){on(i.value);sync();});return i;}
function colText(col){return (col||[]).map(function(b){
  return b.text||(b.items||[]).join('\n')||'';}).join('\n\n');}
function newBlock(t){
  var b={type:t};
  if(t==='list')b.items=[''];
  if(t==='columns')b.columns=[[{type:'paragraph',text:''}],[{type:'paragraph',text:''}]];
  if(t==='heading')b.level=2;
  if(t==='gallery'){b.columns=3;b.images=[];}
  return b;
}
// Mirror of blocks::valid_block_url; the server re-validates on render.
function safeLinkUrl(url){
  var u=String(url||'').trim();
  if(!u||u.length>2000||/[\s<>"'\\`]/.test(u)||u.indexOf('//')===0)return null;
  if(u.charAt(0)==='/'||u.charAt(0)==='#')return u;
  if(/^(https?:\/\/[^/?#]+|mailto:.+|tel:[0-9+().-]+)$/i.test(u))return u;
  return null;
}
// Wrap the selection in before/after; clicking again unwraps. With no
// selection, insert the placeholder already selected so typing replaces it.
function wrapSelection(input,on,before,after,placeholder){
  var start=input.selectionStart==null?input.value.length:input.selectionStart;
  var end=input.selectionEnd==null?start:input.selectionEnd;
  var sel=input.value.slice(start,end);
  var value,selStart,selEnd;
  if(sel.length>=before.length+after.length&&
     sel.indexOf(before)===0&&sel.slice(sel.length-after.length)===after){
    value=input.value.slice(0,start)+sel.slice(before.length,sel.length-after.length)+
      input.value.slice(end);
    selStart=start;selEnd=start+sel.length-before.length-after.length;
  }else if(input.value.slice(start-before.length,start)===before&&
           input.value.slice(end,end+after.length)===after){
    value=input.value.slice(0,start-before.length)+sel+input.value.slice(end+after.length);
    selStart=start-before.length;selEnd=selStart+sel.length;
  }else{
    var inner=sel||placeholder;
    value=input.value.slice(0,start)+before+inner+after+input.value.slice(end);
    selStart=start+before.length;selEnd=selStart+inner.length;
  }
  input.value=value;on(value);sync();input.focus();
  try{input.setSelectionRange(selStart,selEnd);}catch(e){}
}
function applyLink(input,on){
  var url=window.prompt('Link URL (https://… or /path)','https://');
  if(url===null)return;
  url=safeLinkUrl(url);
  if(!url){window.alert('That link is not allowed. Use https://…, /path, #section, mailto: or tel:.');return;}
  wrapSelection(input,on,'<a href="'+url.replace(/&/g,'&amp;')+'">','</a>','link text');
}
// "List" converts a text block into a list block (one item per line, rich
// text kept); inside a list block it toggles bulleted/numbered.
function applyList(input,idx){
  var b=blocks[idx];
  if(b.type==='list'){b.ordered=!b.ordered;sync();render(idx);return;}
  var items=input.value.replace(/<br\s*\/?>/gi,'\n').split('\n')
    .map(function(x){return x.trim();})
    .filter(function(x){return x;});
  blocks[idx]={type:'list',ordered:false,items:items.length?items:['']};
  sync();render(idx);
}
function toolbarButton(label,aria,title,fn){
  var btn=el('button',label);btn.type='button';btn.className='block-toolbar-btn';
  btn.setAttribute('aria-label',aria);btn.title=title;
  btn.style.cssText='border:1px solid #e8d5cb;background:#fff;border-radius:8px;'+
    'padding:3px 10px;cursor:pointer;font-family:inherit;font-weight:800';
  // Keep the textarea selection alive for the click handler.
  btn.addEventListener('mousedown',function(e){e.preventDefault();});
  btn.addEventListener('click',fn);
  return btn;
}
function richField(label,input,on,idx){
  var w=el('div');
  var bar=el('div');bar.className='block-toolbar';
  bar.setAttribute('role','toolbar');bar.setAttribute('aria-label',label+' formatting');
  bar.style.cssText='display:flex;gap:6px;flex-wrap:wrap;margin:4px 0';
  var bold=toolbarButton('Bold','Bold','Bold (Ctrl+B)',function(){
    wrapSelection(input,on,'<strong>','</strong>','bold text');});
  bold.style.fontWeight='900';
  var italic=toolbarButton('Italic','Italic','Italic (Ctrl+I)',function(){
    wrapSelection(input,on,'<em>','</em>','italic text');});
  italic.style.fontStyle='italic';
  bar.appendChild(bold);bar.appendChild(italic);
  bar.appendChild(toolbarButton('Link','Add link','Add link (Ctrl+K)',function(){
    applyLink(input,on);}));
  bar.appendChild(toolbarButton('List',
    blocks[idx].type==='list'?'Toggle numbered list':'Turn into list',
    blocks[idx].type==='list'?'Toggle numbered/bulleted list':'Turn this block into a list',
    function(){applyList(input,idx);}));
  input.addEventListener('keydown',function(e){
    if(!(e.ctrlKey||e.metaKey)||e.altKey)return;
    var k=e.key.toLowerCase();
    if(k==='b'){e.preventDefault();wrapSelection(input,on,'<strong>','</strong>','bold text');}
    else if(k==='i'){e.preventDefault();wrapSelection(input,on,'<em>','</em>','italic text');}
    else if(k==='k'){e.preventDefault();applyLink(input,on);}
  });
  w.appendChild(bar);w.appendChild(field(label,input));
  return w;
}
// "+ Add block here" between blocks (and at both ends): opens a small
// type menu and inserts at that position instead of appending.
function inserter(at){
  var w=el('div');w.className='block-inserter';
  w.style.cssText='margin:2px 0;text-align:center';
  var btn=el('button','+ Add block here');btn.type='button';
  btn.className='block-inserter-btn';
  btn.setAttribute('aria-label','Add block here, position '+(at+1));
  btn.setAttribute('aria-expanded','false');
  btn.style.cssText='border:1px dashed #e8d5cb;background:transparent;border-radius:999px;'+
    'padding:2px 14px;cursor:pointer;font-family:inherit;font-weight:800;color:inherit';
  var menu=el('div');menu.className='block-inserter-menu';menu.hidden=true;
  menu.style.cssText='display:flex;gap:6px;flex-wrap:wrap;justify-content:center;margin:6px 0';
  BLOCK_TYPES.forEach(function(spec){
    var item=toolbarButton(spec[1],'Add '+spec[1]+' block here','Add '+spec[1]+' block',
      function(){blocks.splice(at,0,newBlock(spec[0]));sync();render(at);});
    menu.appendChild(item);
  });
  btn.addEventListener('click',function(){
    menu.hidden=!menu.hidden;
    btn.setAttribute('aria-expanded',menu.hidden?'false':'true');
    if(!menu.hidden&&menu.firstChild)menu.firstChild.focus();
  });
  menu.addEventListener('keydown',function(e){
    if(e.key==='Escape'){menu.hidden=true;btn.setAttribute('aria-expanded','false');btn.focus();}
  });
  w.appendChild(btn);w.appendChild(menu);
  return w;
}
function render(focusIdx){
  list.innerHTML='';
  list.appendChild(inserter(0));
  blocks.forEach(function(b,idx){
    var card=el('div');card.className='block';card.setAttribute('data-block-idx',idx);
    var head=el('div');head.className='block-head';
    head.appendChild(el('b',b.type));
    [['↑','Move block up',function(){if(idx>0){var t=blocks[idx-1];blocks[idx-1]=blocks[idx];blocks[idx]=t;sync();render(idx-1);}}],
     ['↓','Move block down',function(){if(idx<blocks.length-1){var t=blocks[idx+1];blocks[idx+1]=blocks[idx];blocks[idx]=t;sync();render(idx+1);}}],
     ['Delete','Delete block',function(){blocks.splice(idx,1);if(!blocks.length)blocks=[{type:'paragraph',text:''}];sync();render(Math.max(0,idx-1));}]
    ].forEach(function(spec){var btn=el('button',spec[0]);btn.type='button';
      btn.setAttribute('aria-label',spec[1]);btn.addEventListener('click',spec[2]);head.appendChild(btn);});
    card.appendChild(head);
    if(b.type==='paragraph'||b.type==='quote'){
      var onText=function(v){b.text=v;};
      card.appendChild(richField('Text',textArea(b.text,4,onText),onText,idx));
      if(b.type==='quote')card.appendChild(field('Cite',
        textInput(b.cite,function(v){b.cite=v;})));
    }else if(b.type==='code'){
      card.appendChild(field('Code',
        textArea(b.text,6,function(v){b.text=v;})));
    }else if(b.type==='heading'){
      var sel=el('select');[2,3,4].forEach(function(n){var o=el('option','H'+n);o.value=n;
        if((b.level||2)===n)o.selected=true;sel.appendChild(o);});
      sel.addEventListener('change',function(){b.level=parseInt(sel.value,10);sync();});
      card.appendChild(field('Level',sel));
      var onHeading=function(v){b.text=v;};
      card.appendChild(richField('Text',textArea(b.text,2,onHeading),onHeading,idx));
    }else if(b.type==='image'){
      var picker=el('select');var src=document.getElementById('media-options');
      if(src)picker.innerHTML=src.innerHTML;
      picker.setAttribute('aria-label','Choose image from media library');
      var url=textInput(b.url,function(v){b.url=v;});
      picker.addEventListener('change',function(){if(picker.value){b.url=picker.value;url.value=picker.value;sync();}});
      card.appendChild(field('Media library',picker));
      card.appendChild(field('Image URL',url));
      card.appendChild(field('Alt text',textInput(b.alt,function(v){b.alt=v;})));
      card.appendChild(field('Caption',textInput(b.caption,function(v){b.caption=v;})));
    }else if(b.type==='list'){
      var onItems=function(v){
        b.items=v.split('\n').filter(function(x){return x.trim();});};
      card.appendChild(richField('Items (one per line)',
        textArea((b.items||[]).join('\n'),5,onItems),onItems,idx));
      var chk=el('input');chk.type='checkbox';chk.checked=!!b.ordered;
      chk.addEventListener('change',function(){b.ordered=chk.checked;sync();});
      card.appendChild(field('Numbered list',chk));
    }else if(b.type==='button'){
      card.appendChild(field('Button text',textInput(b.text,function(v){b.text=v;})));
      card.appendChild(field('Link URL',textInput(b.url,function(v){b.url=v;})));
    }else if(b.type==='columns'){
      b.columns=b.columns||[[{type:'paragraph',text:''}],[{type:'paragraph',text:''}]];
      b.columns.forEach(function(col,ci){
        card.appendChild(field('Column '+(ci+1),
          textArea(colText(col),4,function(v){
            b.columns[ci]=[{type:'paragraph',text:v}];})));
      });
    }else if(b.type==='form'){
      card.appendChild(field('Form slug',textInput(b.slug,function(v){b.slug=v.trim();})));
    }else if(b.type==='gallery'){
      var cols=el('select');[2,3,4].forEach(function(n){var o=el('option',n+' columns');o.value=n;
        if((b.columns||3)===n)o.selected=true;cols.appendChild(o);});
      cols.addEventListener('change',function(){b.columns=parseInt(cols.value,10);sync();});
      card.appendChild(field('Columns',cols));
      card.appendChild(field('Image URLs (one per line, from media library or https)',
        textArea((b.images||[]).map(function(i){return i.url||'';}).join('\n'),6,function(v){
          b.images=v.split('\n').map(function(x){return x.trim();}).filter(Boolean)
            .map(function(u){return {url:u,alt:''};});})));
    }
    list.appendChild(card);
    list.appendChild(inserter(idx+1));
  });
  if(focusIdx!=null){
    var card=list.querySelector('[data-block-idx="'+focusIdx+'"]');
    if(card){
      var target=card.querySelector('textarea,input,select')||card.querySelector('button');
      if(target)target.focus();
    }
  }
}
document.getElementById('add-block').addEventListener('click',function(){
  blocks.push(newBlock(document.getElementById('add-block-type').value));
  sync();render(blocks.length-1);
});
function showBlocks(){mode.value='blocks';wrap.hidden=false;rawWrap.hidden=true;render();}
function showRaw(){sync();rawAtToggle=raw.value;mode.value='raw';
  wrap.hidden=true;rawWrap.hidden=false;
  document.getElementById('toggle-blocks').hidden=false;raw.focus();}
document.getElementById('toggle-raw').addEventListener('click',showRaw);
document.getElementById('toggle-blocks').addEventListener('click',function(){
  if(rawAtToggle!==null&&raw.value!==rawAtToggle){
    blocks=[{type:'paragraph',text:raw.value}];sync();
  }
  showBlocks();
});
raw.form.addEventListener('submit',function(){if(mode.value==='blocks')sync();});
showBlocks();sync();
})();
