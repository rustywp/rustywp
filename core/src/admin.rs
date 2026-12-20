//! Server-rendered admin: login, dashboard, posts/pages CRUD, terms, media,
//! users, settings. Brand: coral #FF6B4A / ink #2B211F, Baloo 2 + Nunito.
use crate::auth;
use crate::db::{self, esc, AppState, Post, User};
use crate::{account, blocks, icons, mail, registry, updates};
use crate::plugin;
use crate::theme;
use axum::{
    extract::{Form, Multipart, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
};
use serde::Deserialize;

const CSS: &str = r#"
/* Admin design language = approved homepage: flat warm ground, ink borders,
   hard offset shadows, one coral accent, teal reserved for focus/health.
   Dense-UI adaptation: softer line-weight on inputs/tables, same tokens. */
:root{--ground:#FFFBF7;--ink:#2B211F;--muted:#6E5B55;--coral:#FF6B4A;--coral-deep:#E04E2C;
--peach:#FFE3D9;--line:#F0DCD2;--teal:#2DD4BF;--teal-deep:#0B7A5C;--amber:#FFB25E;
--cream:#FFFBF7;--mist:#FFC9B3;--red:#B3261E;--radius:18px;
--mono:ui-monospace,'SF Mono',SFMono-Regular,Menlo,Consolas,monospace;
--shadow:5px 5px 0 var(--line);--ease:cubic-bezier(.22,1,.36,1)}
*{box-sizing:border-box}
[hidden]{display:none!important}
html{scroll-behavior:smooth}
body{margin:0;font-family:Nunito,system-ui,sans-serif;background:var(--ground);color:var(--ink);
font-size:16px;line-height:1.55;-webkit-font-smoothing:antialiased}
::selection{background:var(--coral);color:#fff}
h1,h2,h3,.brand,.stat{font-family:'Baloo 2',Nunito,sans-serif;text-wrap:balance}
h1{font-size:clamp(30px,4vw,38px);font-weight:800;line-height:1.05;letter-spacing:-.01em;margin:0 0 6px}
h2{font-size:22px;font-weight:800;line-height:1.15;margin:0 0 12px}
h3{font-size:18px;font-weight:700;margin:18px 0 8px}
p{margin:0 0 14px}
a{color:var(--ink);font-weight:700;text-decoration:underline;text-decoration-color:var(--coral);
text-decoration-thickness:2px;text-underline-offset:3px;transition:color .15s}
a:hover{color:var(--coral-deep)}
:focus-visible{outline:3px solid var(--teal-deep);outline-offset:2px;border-radius:6px}
code{font-family:var(--mono);font-size:13px;background:#FFF0E8;border:1px solid var(--line);
border-radius:6px;padding:1px 6px;overflow-wrap:anywhere}
pre{background:#171110;color:#FFD9CC;border:2px solid var(--ink);border-radius:14px;
padding:16px;overflow:auto;font-family:var(--mono);font-size:13.5px;line-height:1.55}
details{margin:12px 0}
summary{font-family:'Baloo 2',Nunito,sans-serif;font-weight:700;font-size:17px;cursor:pointer}
summary::marker{color:var(--coral)}
.icon{vertical-align:-3px;flex:0 0 auto}
.muted{color:var(--muted)}
.spacer{flex:1}
.inline{display:inline}

/* ---------- shell + sidebar ---------- */
.shell{display:flex;min-height:100dvh;align-items:flex-start}
aside.sidebar{position:sticky;top:0;height:100dvh;overflow-y:auto;scrollbar-width:thin;
background:var(--ink);color:var(--ground);width:238px;flex:0 0 238px;
padding:22px 14px 18px;display:flex;flex-direction:column;gap:2px}
aside.sidebar a{color:#F3E4DC;text-decoration:none;font-weight:700;font-size:15px;
padding:8px 11px;border-radius:12px;display:flex;align-items:center;gap:10px;
transition:background .15s,color .15s,transform .15s var(--ease)}
aside.sidebar a .icon{opacity:.85}
aside.sidebar a:hover{background:rgba(255,251,247,.09);color:#fff;transform:translateX(2px)}
aside.sidebar a.active{background:var(--coral);color:#fff;font-weight:800;
box-shadow:3px 3px 0 rgba(0,0,0,.35)}
aside.sidebar a.active .icon{opacity:1}
aside.sidebar a.brand{font-size:27px;font-weight:800;line-height:1;color:var(--ground);
padding:2px 11px 14px;letter-spacing:-.01em;gap:0}
aside.sidebar a.brand:hover{background:none;transform:none;color:var(--ground)}
.brand span{color:var(--coral)}
.nav-group{margin:20px 11px 6px;font-family:var(--mono);font-size:10.5px;font-weight:700;
letter-spacing:.16em;text-transform:uppercase;color:#C9A892}
.who{margin-top:12px;padding:14px 11px 4px;border-top:1px solid #4A3A36;
color:#D8C4BA;font-size:13.5px;font-weight:700;overflow-wrap:anywhere}
aside.sidebar form{padding:8px 0 0}
aside.sidebar .btn.ghost{width:100%;justify-content:center;background:transparent;
color:var(--ground);border-color:#5A463F;box-shadow:none}
aside.sidebar .btn.ghost:hover{background:rgba(255,251,247,.09);border-color:#8A6F63;transform:none}
main{flex:1;min-width:0;max-width:1060px;margin:0 auto;padding:36px 32px 72px;width:100%}
main>h1+p.muted{font-weight:700;font-size:16.5px;margin-bottom:22px}
.topbar{display:none}

/* ---------- cards + dashboard ---------- */
.card{background:#fff;border:2px solid var(--ink);border-radius:var(--radius);
padding:24px;margin:18px 0;box-shadow:var(--shadow)}
.card:has(>table){overflow-x:auto}
.card>:last-child{margin-bottom:0}
a.card{display:block;text-decoration:none;color:inherit;margin:0;
transition:transform .18s var(--ease),box-shadow .18s var(--ease)}
a.card:hover{color:inherit;transform:translate(-1px,-1px);box-shadow:6px 6px 0 var(--peach)}
a.card .muted{font-weight:800}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(168px,1fr));gap:18px;margin:18px 0}
.widget-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(300px,100%),1fr));
gap:18px;margin:18px 0}
.widget-grid .card{margin:0}
.stat-icon{display:inline-flex;align-items:center;justify-content:center;width:40px;height:40px;
border-radius:50%;background:var(--peach);border:2px solid var(--ink);color:var(--coral-deep);
margin-bottom:12px}
.stat{font-size:42px;font-weight:800;line-height:1;font-variant-numeric:tabular-nums;margin-bottom:4px}
.checklist{list-style:none;padding:0;margin:0 0 16px}
.checklist li{display:flex;align-items:center;gap:9px;margin:0;padding:9px 2px;
border-bottom:1px solid var(--line);font-weight:700}
.checklist li:last-child{border-bottom:0}
.checklist .icon{color:var(--coral-deep)}
.health-ok{color:var(--teal-deep);font-weight:800}
.health-bad{color:var(--coral-deep);font-weight:800}

/* ---------- buttons ---------- */
.btn{display:inline-flex;align-items:center;gap:7px;background:var(--coral);color:#fff;
border:2px solid var(--ink);border-radius:999px;padding:9px 20px;font:inherit;font-size:15px;
font-weight:800;line-height:1.25;cursor:pointer;text-decoration:none;
box-shadow:3px 3px 0 var(--ink);
transition:transform .15s var(--ease),box-shadow .15s var(--ease),background .15s}
.btn:hover{background:var(--coral-deep);color:#fff;transform:translate(-1px,-1px);
box-shadow:4px 4px 0 var(--ink)}
.btn:active{transform:translate(2px,2px);box-shadow:1px 1px 0 var(--ink)}
.btn.ghost{background:#fff;color:var(--ink);box-shadow:3px 3px 0 var(--line)}
.btn.ghost:hover{background:var(--peach);color:var(--ink);box-shadow:4px 4px 0 var(--mist)}
.btn.danger{background:#fff;color:var(--red);box-shadow:3px 3px 0 var(--line);padding:6px 15px;font-size:14px}
.btn.danger:hover{background:#FDECEA;color:var(--red);box-shadow:4px 4px 0 #F2B8B0}
.tabs{display:flex;gap:9px;flex-wrap:wrap;margin:16px 0}
.tabs .btn{padding:7px 16px;font-size:14.5px}
.actions form{display:inline-block;margin:0 6px 6px 0}

/* ---------- forms ---------- */
label{font-weight:800;font-size:14px}
label .muted{font-weight:600}
input,select,textarea{width:100%;padding:11px 13px;background:#fff;color:var(--ink);
border:1.5px solid #DCC3B4;border-radius:12px;margin:6px 0 16px;
font:inherit;font-size:15.5px;line-height:1.45;
transition:border-color .15s,box-shadow .15s}
input::placeholder,textarea::placeholder{color:#9A857D}
input:hover,select:hover,textarea:hover{border-color:#C9A892}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--ink);
box-shadow:0 0 0 3px #B9F0E6}
input[type=checkbox],input[type=radio]{width:18px;height:18px;margin:0 7px 0 0;padding:0;
accent-color:var(--coral-deep);vertical-align:-3px;cursor:pointer}
input[type=checkbox]:focus-visible,input[type=radio]:focus-visible{outline:3px solid var(--teal-deep)}
input[type=color]{width:64px;height:46px;padding:4px;cursor:pointer}
input[type=file]{padding:9px 13px;font-weight:700}
input[name=title]{font-family:'Baloo 2',Nunito,sans-serif;font-size:21px;font-weight:700;
padding:13px 15px}
textarea{resize:vertical}
#raw-content{font-family:var(--mono);font-size:14px;line-height:1.6;background:#FFFCF9}
.cat-checks{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));
gap:6px 14px;margin:8px 0 16px}
.cat-checks label{font-weight:700;display:flex;align-items:center;gap:2px;
padding:7px 10px;border:1.5px solid var(--line);border-radius:10px;cursor:pointer;
transition:border-color .15s,background .15s}
.cat-checks label:hover{border-color:var(--mist);background:#FFF6F0}
.cat-checks label:has(input:checked){border-color:var(--ink);background:var(--peach)}
.two-col{display:grid;grid-template-columns:1fr 1fr;gap:18px}
.err{background:#FDECEA;border:2px solid var(--ink);border-radius:14px;padding:13px 16px;
font-weight:700;box-shadow:4px 4px 0 var(--line)}
.warn{background:#FFF3D9;border:2px solid var(--ink);border-radius:14px;padding:13px 16px;
font-weight:700;box-shadow:4px 4px 0 var(--line)}

/* ---------- tables + badges ---------- */
table{width:100%;border-collapse:collapse;font-size:15px}
th{font-family:var(--mono);font-size:11px;font-weight:700;letter-spacing:.09em;
text-transform:uppercase;color:var(--muted);text-align:left;
padding:6px 10px 10px;border-bottom:2px solid var(--ink)}
td{padding:12px 10px;border-bottom:1px solid var(--line);vertical-align:middle}
tr:last-child td{border-bottom:0}
tbody tr,table tr{transition:background .12s}
table tr:hover td{background:#FFF6F0}
table tr:first-child:hover td{background:transparent}
.thumb{width:64px;height:44px;object-fit:cover;border-radius:9px;border:1.5px solid var(--line);
vertical-align:middle;margin-right:10px}
.badge{display:inline-block;background:var(--peach);border:1.5px solid var(--ink);
border-radius:999px;padding:1px 10px;font-family:var(--mono);font-size:11px;font-weight:700;
letter-spacing:.05em;text-transform:uppercase;white-space:nowrap}
.badge.publish,.badge.approved{background:#C9F5EC}
.badge.draft{background:#fff;color:var(--muted)}
.badge.pending,.badge.scheduled{background:#FFE7C2}
.badge.spam{background:#FBD9D3}

/* ---------- editor ---------- */
.sticky-bar{position:sticky;top:0;z-index:5;background:#fff;display:flex;gap:9px;
align-items:center;flex-wrap:wrap;padding:12px 0;margin:-8px 0 16px;
border-bottom:2px solid var(--line)}
.sticky-bar strong{font-family:'Baloo 2',Nunito,sans-serif;font-size:19px;font-weight:800}
.editor-bar{display:flex;gap:9px;flex-wrap:wrap;align-items:center;margin:12px 0}
.editor-bar select,.editor-bar input{width:auto;margin:0}
.editor-bar label{margin:0}
.editor-tabs{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0 12px}
.editor-tabs button{border:2px solid var(--ink);background:#fff;color:var(--ink);
border-radius:999px;padding:7px 17px;font:inherit;font-size:14.5px;font-weight:800;cursor:pointer;
display:inline-flex;gap:7px;align-items:center;box-shadow:3px 3px 0 var(--line);
transition:transform .15s var(--ease),box-shadow .15s var(--ease),background .15s}
.editor-tabs button:hover{background:var(--peach)}
.editor-tabs button.active{background:var(--ink);color:var(--ground);box-shadow:3px 3px 0 var(--peach)}
#editorjs-wrap{border:2px solid var(--ink);border-radius:var(--radius);background:#fff;
padding:20px 56px 26px;margin:8px 0 18px;min-height:240px;box-shadow:var(--shadow)}
#editorjs-wrap>p.muted{font-size:13.5px;font-weight:700;margin:16px 0 0}
#editorjs{font-size:17px;line-height:1.65}
#editorjs .ce-block__content,#editorjs .ce-toolbar__content{max-width:100%}
#editorjs .ce-header{font-family:'Baloo 2',Nunito,sans-serif;font-weight:800;line-height:1.15}
#editorjs .cdx-input{border:1.5px solid var(--line);border-radius:10px;box-shadow:none}
#editorjs .cdx-input:focus{border-color:var(--ink)}
.ce-toolbar__plus,.ce-toolbar__settings-btn{border-radius:9px}
.ce-toolbar__plus:hover,.ce-toolbar__settings-btn:hover{background:var(--peach)}
.ce-popover,.ce-inline-toolbar,.ce-conversion-toolbar{border:2px solid var(--ink)!important;
border-radius:14px!important;box-shadow:5px 5px 0 var(--line)!important;font-family:Nunito,sans-serif}
.ce-popover-item:hover,.ce-inline-tool:hover{background:var(--peach)!important}
.ce-block--selected .ce-block__content{background:#FFF0E8}
.block{border:1.5px solid var(--line);border-left:5px solid var(--coral);border-radius:14px;
padding:14px 16px;margin:10px 0;background:#FFFCF9}
.block-head{display:flex;gap:7px;align-items:center;margin-bottom:8px}
.block-head b{flex:1;text-transform:capitalize;font-family:'Baloo 2',Nunito,sans-serif;
font-size:17px;font-weight:800}
.block-head button,.block-toolbar-btn{border:1.5px solid #DCC3B4;background:#fff;color:var(--ink);
border-radius:9px;padding:4px 12px;cursor:pointer;font:inherit;font-size:14px;font-weight:800;
transition:background .15s,border-color .15s}
.block-head button:hover,.block-toolbar-btn:hover{background:var(--peach);border-color:var(--ink)}
.block textarea,.block input,.block select{margin:5px 0 10px}
.block-toolbar{display:flex;gap:6px;flex-wrap:wrap;margin:6px 0}
.block-inserter{margin:4px 0;text-align:center}
.block-inserter-btn{border:1.5px dashed #D8BBA9;background:transparent;color:var(--muted);
border-radius:999px;padding:3px 16px;cursor:pointer;font:inherit;font-size:14px;font-weight:800;
transition:color .15s,border-color .15s,background .15s}
.block-inserter-btn:hover{color:var(--coral-deep);border-color:var(--coral);background:#FFF6F0}
.block-inserter-menu{display:flex;gap:6px;flex-wrap:wrap;justify-content:center;margin:8px 0}
.ejs-tool{border:1.5px solid var(--line);border-radius:14px;padding:14px 16px;margin:8px 0;background:#FFFCF9}
.ejs-field{display:block;margin:8px 0}
.ejs-field span{display:block;font-size:12.5px;font-weight:800;color:var(--muted);
text-transform:uppercase;letter-spacing:.06em;margin-bottom:4px}
.ejs-preview{max-width:100%;max-height:240px;border-radius:12px;display:block;
border:1.5px solid var(--line)}

/* ---------- media, menus, misc pages ---------- */
.media-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));
gap:16px;margin:10px 0 18px}
.media-grid img{width:100%;height:112px;object-fit:cover;border-radius:12px;
background:#F6ECE6;border:1.5px solid var(--line)}
.media-card{display:block;cursor:pointer;font-weight:700}
.media-card img{width:100%;height:112px;object-fit:cover;border-radius:12px;display:block;
border:2px solid var(--line);transition:border-color .15s,box-shadow .15s,transform .15s var(--ease)}
.media-card:hover img{border-color:var(--mist)}
.media-card:has(input:checked) img{border-color:var(--ink);box-shadow:4px 4px 0 var(--coral)}
.media-card span{display:block;font-size:13px;color:var(--muted);margin-top:6px;
white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.menu-row[draggable=true]{cursor:grab}
.preview-frame{width:100%;height:520px;border:2px solid var(--ink);border-radius:var(--radius);
background:#fff;box-shadow:var(--shadow)}
.fb-row{display:flex;flex-wrap:wrap;gap:10px 14px;align-items:end;border:1.5px solid var(--line);
border-left:5px solid var(--coral);border-radius:14px;padding:14px 16px;margin:10px 0;background:#FFFCF9}
.fb-row label{flex:1 1 150px}
.fb-row input,.fb-row select{margin:5px 0 0}
.login{max-width:430px;margin:11vh auto;padding:34px 32px;border-radius:22px;
box-shadow:8px 8px 0 var(--ink)}
.login h1{font-size:33px;margin-bottom:16px}
.login form .btn{width:100%;justify-content:center;padding:12px 20px;font-size:16px}

/* ---------- responsive ---------- */
@media(max-width:900px){.two-col{grid-template-columns:1fr}}
@media(max-width:760px){
.shell{flex-direction:column;align-items:stretch}
.topbar{display:flex;align-items:center;gap:14px;background:var(--ink);color:var(--ground);
padding:13px 16px;position:sticky;top:0;z-index:20}
.topbar .brand{font-size:24px;font-weight:800;line-height:1;color:var(--ground);gap:0}
.topbar button{display:inline-flex;align-items:center;gap:7px;background:var(--coral);color:#fff;
border:2px solid var(--ground);border-radius:999px;padding:7px 16px;font:inherit;font-weight:800;
cursor:pointer;box-shadow:3px 3px 0 rgba(0,0,0,.4)}
aside.sidebar{width:100%;flex:none;display:none;position:static;height:auto;max-height:none;
padding-top:6px}
aside.sidebar.open{display:flex}
aside.sidebar a.brand{display:none}
main{padding:24px 16px 56px}
.card{padding:19px;border-radius:16px}
.login{margin:6vh auto;padding:28px 22px}
.grid{grid-template-columns:repeat(auto-fit,minmax(148px,1fr));gap:14px}
table{min-width:640px}
td:nth-child(2){min-width:190px}
#editorjs-wrap{padding:14px 12px 20px 46px}
.sticky-bar{top:60px}
}
@media(prefers-reduced-motion:reduce){
html{scroll-behavior:auto}
*,*::before,*::after{transition-duration:.01ms!important;animation-duration:.01ms!important}
}
"#;

pub(crate) fn layout(title: &str, user: Option<&User>, csrf: &str, body: &str) -> Html<String> {
    layout_active(title, user, csrf, body, "")
}
pub(crate) fn layout_active(title: &str, user: Option<&User>, csrf: &str, body: &str, active: &str) -> Html<String> {
    // Sidebar highlight: explicit key wins, else derive from the page title
    // so every admin page shows where you are (presentation only).
    let active = if active.is_empty() {
        match title {
            "Dashboard" => "dashboard", "Posts" | "New post" => "posts",
            "Pages" | "New page" => "pages", "Categories" => "categories",
            "Tags" => "tags", "Media" => "media", "Comments" => "comments",
            "Post types" => "types", "Menus" => "menus", "Themes" => "themes",
            "Customizer" => "customizer", "Plugins" => "plugins",
            "Registry" => "registry", "Forms" | "Form inbox" | "Edit form" => "forms",
            "Backup" | "Restore complete" => "backup", "Redirects" => "redirects",
            "API Keys" => "api-keys", "Settings" => "settings", "Users" => "users",
            "Updates" => "updates", "Profile" => "profile",
            t if t.starts_with("Import") => "import",
            _ => "",
        }
    } else { active };
    let link = |href: &str, icon: &str, label: &str, key: &str| format!(
        r#"<a href="{href}"{}>{}{label}</a>"#,
        if active == key { r#" class="active" aria-current="page""# } else { "" },
        icons::icon(icon));
    let sidebar = match user {
        Some(u) => {
            let mut n = String::new();
            n += &link("/admin", "layout-dashboard", "Dashboard", "dashboard");
            n += r#"<div class="nav-group">Content</div>"#;
            n += &link("/admin/posts?kind=post", "file-text", "Posts", "posts");
            n += &link("/admin/posts?kind=page", "file", "Pages", "pages");
            n += &link("/admin/categories", "folder", "Categories", "categories");
            n += &link("/admin/tags", "tags", "Tags", "tags");
            n += &link("/admin/media", "image", "Media", "media");
            n += &link("/admin/comments", "message-square", "Comments", "comments");
            n += &link("/admin/types", "blocks", "Types", "types");
            if u.can_manage_terms() {
                n += r#"<div class="nav-group">Appearance</div>"#;
                n += &link("/admin/menus", "compass", "Menus", "menus");
            }
            if u.is_admin() {
                if !u.can_manage_terms() { n += r#"<div class="nav-group">Appearance</div>"#; }
                n += &link("/admin/themes", "palette", "Themes", "themes");
                n += &link("/admin/customizer", "sparkles", "Customizer", "customizer");
                n += r#"<div class="nav-group">Extend</div>"#;
                n += &link("/admin/plugins", "plug", "Plugins", "plugins");
                n += &link("/admin/registry", "store", "Registry", "registry");
                n += &link("/admin/forms", "clipboard-list", "Forms", "forms");
                n += r#"<div class="nav-group">Tools</div>"#;
                n += &link("/admin/import", "download", "Import", "import");
                n += &link("/admin/backup", "save", "Backup", "backup");
                n += &link("/admin/redirects", "corner-down-right", "Redirects", "redirects");
                n += &link("/admin/api-keys", "key-round", "API Keys", "api-keys");
                n += r#"<div class="nav-group">Settings</div>"#;
                n += &link("/admin/settings", "settings", "Settings", "settings");
                n += &link("/admin/users", "users", "Users", "users");
                n += &link("/admin/updates", "circle-arrow-up", "Updates", "updates");
            }
            n += r#"<div class="nav-group">You</div>"#;
            n += &link("/admin/profile", "user", "Profile", "profile");
            format!(r#"<div class="topbar"><button type="button" id="nav-toggle" aria-expanded="false" aria-controls="sidebar">{menu_icon} Menu</button><span class="brand">Rusty<span>WP</span></span></div>
            <aside class="sidebar" id="sidebar"><a class="brand" href="/admin">Rusty<span>WP</span></a>{n}
            <div class="spacer"></div><a href="/" target="_blank">{ext_icon}View site</a>
            <div class="who" title="{}">{} ({})</div>
            <form method="post" action="/admin/logout">
              <input type="hidden" name="csrf" value="{csrf}">
              <button class="btn ghost" type="submit">{logout_icon} Log out</button></form></aside>"#,
            esc(&u.email), esc(&u.username), esc(&u.role),
            menu_icon = icons::icon("menu"), ext_icon = icons::icon("external-link"),
            logout_icon = icons::icon("log-out"))
        }
        None => String::new(),
    };
    let shell = if user.is_some() { "shell" } else { "" };
    Html(format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <title>{} · RustyWP Admin</title>
        <link rel="icon" href="/favicon.ico" sizes="16x16 32x32 48x48">
        <link rel="icon" type="image/png" sizes="180x180" href="/favicon.png">
        <link rel="apple-touch-icon" href="/favicon.png">
        <link rel="preconnect" href="https://fonts.googleapis.com">
        <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
        <link href="https://fonts.googleapis.com/css2?family=Baloo+2:wght@700;800&family=Nunito:wght@400;600;700;800;900&display=swap" rel="stylesheet">
        <style>{CSS}</style></head><body>
        <div class="{shell}">{sidebar}<main>{body}</main></div><script src="/admin.js"></script></body></html>"#, esc(title)))
}

pub(crate) fn redirect(to: &str) -> Response { Redirect::to(to).into_response() }
pub(crate) fn forbidden(msg: &str) -> Response {
    (StatusCode::FORBIDDEN, layout("Something went wrong", None, "",
        &format!(r#"<div class="card login"><h1>That didn't work 🦀</h1><p class="err">{}</p>
        <p><a class="btn" href="/admin">← Back to admin</a>
        <a class="btn ghost" href="javascript:history.back()">Go back</a></p></div>"#, esc(msg)))).into_response()
}

/// Returns the session or a redirect-to-login response.
pub(crate) fn require(state: &AppState, headers: &HeaderMap) -> Result<auth::Session, Response> {
    let c = state.db();
    auth::current_session(&c, headers).ok_or_else(|| redirect("/admin/login"))
}
pub(crate) fn check_csrf(s: &auth::Session, given: &str) -> Result<(), Response> {
    if auth::ct_eq(given, &s.csrf) { Ok(()) } else { Err(forbidden("Bad CSRF token. Reload the form and try again.")) }
}

// ---------- login / logout ----------
/// Legacy installs only: pre-fix seeds used a known password. Used
/// for the authenticated dashboard health warning — never shown on
/// the unauthenticated login page.
pub(crate) fn default_password_in_use(c: &rusqlite::Connection) -> bool {
    let hash: Option<String> = c.query_row(
        "SELECT password_hash FROM users WHERE username='admin' AND role='admin'", [], |r| r.get(0)).ok();
    hash.is_some_and(|h| auth::verify_password("rusty-admin", &h))
}
// Login CSRF: double-submit cookie (no session exists yet to bind a token to).
fn login_page(error: bool) -> Response {
    // Never hint credentials here: this page is unauthenticated. The
    // first admin's one-time password is printed to the server console.
    let token = auth::random_token();
    let err = if error { r#"<p class="err">Wrong username or password. Rusty counted twice.</p>"# } else { "" };
    let mut r = layout("Log in", None, "", &format!(r#"<div class="card login"><h1>Welcome back 🦀</h1>{err}
        <form method="post" action="/admin/login">
        <input type="hidden" name="csrf" value="{token}">
        <label>Username</label><input name="username" required autocomplete="username">
        <label>Password</label><input name="password" type="password" required autocomplete="current-password">
        <button class="btn" type="submit">Log in</button></form><p><a href="/admin/forgot-password">Forgot password?</a></p></div>"#)).into_response();
    r.headers_mut().insert(header::SET_COOKIE,
        format!("rustywp_login_csrf={token}; Path=/admin; HttpOnly; SameSite=Lax; Max-Age=3600").parse().unwrap());
    r
}

pub async fn login_form(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if require(&state, &headers).is_ok() { return redirect("/admin"); }
    login_page(false)
}

#[derive(Deserialize)]
pub struct LoginForm { #[serde(default)] csrf: String, username: String, password: String }

pub async fn login(State(state): State<AppState>, headers: HeaderMap, Form(f): Form<LoginForm>) -> Response {
    let cookie = auth::cookie(&headers, "rustywp_login_csrf").unwrap_or_default();
    if cookie.is_empty() || !auth::ct_eq(&cookie, &f.csrf) {
        return forbidden("Bad CSRF token. Reload the form and try again.");
    }
    let c = state.db();
    match auth::verify_credentials(&c, &f.username, &f.password) {
        Some(user_id) if account::totp_required(&c, user_id) => {
            // Password ok, second factor pending: short-lived pending token.
            let token = auth::random_token();
            c.execute("DELETE FROM totp_pending WHERE user_id=?1", [user_id]).ok();
            c.execute("INSERT INTO totp_pending(token_hash,user_id,expires_at)
                       VALUES(?1,?2,datetime('now','+5 minutes'))",
                      rusqlite::params![auth::token_hash(&token), user_id]).ok();
            let mut r = totp_page(false);
            r.headers_mut().append(header::SET_COOKIE,
                format!("rustywp_totp_pending={token}; Path=/admin; HttpOnly; SameSite=Lax; Max-Age=300")
                    .parse().unwrap());
            r
        }
        Some(user_id) => match auth::create_session(&c, user_id) {
            Some((token, _)) => {
                let mut r = redirect("/admin");
                r.headers_mut().insert(header::SET_COOKIE, auth::session_cookie_header(&token).parse().unwrap());
                r
            }
            None => login_page(true),
        },
        None => login_page(true),
    }
}

#[derive(Deserialize)]
pub struct CsrfForm { #[serde(default)] pub csrf: String }

pub async fn logout(State(state): State<AppState>, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    if let Ok(s) = require(&state, &headers) {
        if check_csrf(&s, &f.csrf).is_err() { return forbidden("Bad CSRF token."); }
    }
    { let c = state.db(); auth::logout(&c, &headers); }
    let mut r = redirect("/admin/login");
    r.headers_mut().insert(header::SET_COOKIE, auth::CLEAR_COOKIE.parse().unwrap());
    r
}

// ---------- dashboard ----------
fn health_icon(bad: bool) -> String {
    if bad { format!(r#"<span class="health-bad">{}</span>"#, icons::icon("triangle-alert")) }
    else { format!(r#"<span class="health-ok">{}</span>"#, icons::icon("circle-check")) }
}
pub async fn dashboard(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let (title, counts, recent, pending, health, checklist) = {
        let c = state.db();
        let n = |sql: &str| c.query_row::<i64, _, _>(sql, [], |r| r.get(0)).unwrap_or(0);
        // Authors see only their own numbers; editors/admins see the site.
        let own = if s.user.can_manage_terms() { String::new() }
            else { format!(" AND author_id={}", s.user.id) };
        let counts = [
            ("file-text", "Posts", "/admin/posts?kind=post", n(&format!("SELECT COUNT(*) FROM posts WHERE kind='post'{own}"))),
            ("file", "Pages", "/admin/posts?kind=page", n(&format!("SELECT COUNT(*) FROM posts WHERE kind='page'{own}"))),
            ("image", "Media", "/admin/media", n(&if s.user.can_manage_terms() {
                "SELECT COUNT(*) FROM media".to_string()
            } else { format!("SELECT COUNT(*) FROM media WHERE uploaded_by={}", s.user.id) })),
            ("message-square", "Pending comments", "/admin/comments", n(&if s.user.can_manage_terms() {
                "SELECT COUNT(*) FROM comments WHERE status='pending'".to_string()
            } else { format!("SELECT COUNT(*) FROM comments cm JOIN posts p ON p.id=cm.post_id WHERE cm.status='pending' AND p.author_id={}", s.user.id) })),
            ("calendar", "Scheduled", "/admin/posts?kind=post", n(&format!("SELECT COUNT(*) FROM posts WHERE status='publish' AND publish_at > datetime('now'){own}"))),
        ];
        let recent: Vec<Post> = db::list_posts(&c, false).into_iter()
            .filter(|p| s.user.can_edit_post(p.author_id)).take(5).collect();
        let mut st = c.prepare("SELECT cm.author_name,cm.body,p.title FROM comments cm
            JOIN posts p ON p.id=cm.post_id WHERE cm.status='pending'
            AND (?1=1 OR p.author_id=?2) ORDER BY cm.id DESC LIMIT 5").unwrap();
        let pending: Vec<(String,String,String)> = st.query_map(
            rusqlite::params![s.user.can_manage_terms() as i64, s.user.id],
            |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)))
            .unwrap().filter_map(|x| x.ok()).collect();
        let smtp_ok = mail::smtp_configured(&c);
        let health = (default_password_in_use(&c), smtp_ok,
                      db::site_url(&c).is_empty());
        let title_now = db::site_title(&c);
        let checklist = if !s.user.is_admin() || db::get_setting(&c, "onboarding_dismissed").as_deref() == Some("1") {
            None
        } else {
            Some(vec![
                (title_now != "RustyWP 🦀", "Set your site title", "/admin/settings"),
                (n("SELECT COUNT(*) FROM posts WHERE kind='page' AND slug<>'about'") > 0,
                 "Create your first page", "/admin/posts/new?kind=page"),
                (n("SELECT COUNT(*) FROM menus") > 0, "Create a menu", "/admin/menus"),
                (!health.0, "Change the initial password", "/admin/profile"),
            ])
        };
        (title_now, counts, recent, pending, health, checklist)
    };
    let cards: String = counts.iter().map(|(icon, k, href, v)| format!(
        r#"<a class="card" href="{href}"><div class="stat-icon">{}</div><div class="stat">{v}</div><div class="muted">{k}</div></a>"#,
        icons::icon(icon))).collect();
    let recent_rows: String = if recent.is_empty() {
        "<p class=\"muted\">No posts yet.</p>".into()
    } else { recent.iter().map(|p| format!(
        r#"<p><a href="/admin/posts/{}/edit"><strong>{}</strong></a> <span class="badge">{}</span> <span class="muted">{}</span></p>"#,
        p.id, esc(&p.title), esc(&p.status), esc(p.created_at.get(..10).unwrap_or("")))).collect() };
    let pending_rows: String = if pending.is_empty() {
        "<p class=\"muted\">Nothing waiting. Rusty is calm. 🦀</p>".into()
    } else { pending.iter().map(|(a,b,t)| format!(
        "<p><strong>{}</strong> on {}<br><span class=\"muted\">{}</span></p>",
        esc(a), esc(t), esc(&b.chars().take(120).collect::<String>()))).collect() };
    let (default_pw, smtp_ok, no_url) = health;
    let health_rows = format!(
        r#"<p>{} Default password {}</p><p>{} Email (SMTP) {}</p>
           <p>{} Site URL {}</p><p>🦀 RustyWP v{} — <a href="/admin/updates">check for updates</a></p>"#,
        health_icon(default_pw),
        if default_pw {r#"still in use — <a href="/admin/profile">change it</a>"#} else {"changed"},
        health_icon(!smtp_ok),
        if smtp_ok {"configured"} else {"not configured — password reset and form mail won't send"},
        health_icon(no_url),
        if no_url {r#"not set — <a href="/admin/settings">set it for correct SEO links</a>"#} else {"set"},
        updates::CURRENT);
    let health_widget = if s.user.is_admin() {
        format!(r#"<div class="card"><h2>Site health</h2>{health_rows}</div>"#)
    } else { String::new() };
    let checklist_html = match checklist {
        Some(items) => {
            let rows: String = items.iter().map(|(done, label, href)| format!(
                r#"<li>{} <a href="{href}">{label}</a></li>"#,
                if *done { icons::icon("circle-check") } else { icons::icon("square") })).collect();
            format!(r#"<div class="card"><h2>Getting started 🦀</h2>
                <ul class="checklist">{rows}</ul>
                <form method="post" action="/admin/onboarding/dismiss">
                <input type="hidden" name="csrf" value="{}">
                <button class="btn ghost" type="submit">Dismiss checklist</button></form></div>"#, s.csrf)
        }
        None => String::new(),
    };
    layout_active("Dashboard", Some(&s.user), &s.csrf, &format!(
        r#"<h1>{}</h1><p class="muted">Hi {}. Your site, carried home.</p>
           {checklist_html}
           <div class="grid">{cards}</div>
           <p><a class="btn" href="/admin/posts/new?kind=post">+ New post</a>
              <a class="btn ghost" href="/admin/posts/new?kind=page">+ New page</a>
              <a class="btn ghost" href="/admin/media">Upload media</a></p>
           <div class="widget-grid">
             <div class="card"><h2>Recent posts</h2>{recent_rows}</div>
             <div class="card"><h2>Pending comments</h2>{pending_rows}
               <p><a href="/admin/comments">Moderate comments →</a></p></div>
             <div class="card"><h2>Quick draft</h2>
               <form method="post" action="/admin/quick-draft">
               <input type="hidden" name="csrf" value="{}">
               <label>Title</label><input name="title" required placeholder="Idea in one line">
               <label>Notes</label><textarea name="content" rows="3"></textarea>
               <button class="btn" type="submit">Save draft</button></form></div>
             {health_widget}
           </div>"#,
        esc(&title), esc(&s.user.username), s.csrf), "dashboard").into_response()
}

pub async fn dismiss_onboarding(State(state): State<AppState>, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    { let c = state.db(); db::set_setting(&c, "onboarding_dismissed", "1"); }
    redirect("/admin")
}

#[derive(Deserialize)]
pub struct QuickDraftForm { #[serde(default)] csrf: String, title: String,
    #[serde(default)] content: String }
pub async fn quick_draft(State(state): State<AppState>, headers: HeaderMap, Form(f): Form<QuickDraftForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let title = f.title.trim();
    if title.is_empty() || title.chars().count() > 300 {
        return forbidden("Give the draft a title (max 300 characters).");
    }
    let id = {
        let c = state.db();
        let slug = db::unique_slug(&c, &db::slugify(title), 0);
        let body = format!("<p>{}</p>", esc(f.content.trim()));
        if c.execute("INSERT INTO posts(slug,title,content,kind,status,author_id) VALUES(?1,?2,?3,'post','draft',?4)",
            rusqlite::params![slug, title, body, s.user.id]).is_err() {
            return forbidden("Could not save the draft.");
        }
        c.last_insert_rowid()
    };
    redirect(&format!("/admin/posts/{id}/edit"))
}

// ---------- posts / pages ----------
#[derive(Deserialize)]
pub struct KindQuery { kind: Option<String>, #[serde(default)] q: Option<String>, #[serde(default)] status: Option<String> }
/// Valid kinds: post, page, or a registered custom type; anything else -> post.
fn kind_of(state: &AppState, q: &KindQuery) -> String {
    let k = q.kind.as_deref().unwrap_or("post");
    let c = state.db();
    if db::kind_exists(&c, k) { k.to_string() } else { "post".into() }
}
fn kind_heading(state: &AppState, kind: &str) -> String {
    let c = state.db();
    db::kind_label(&c, kind)
}

pub async fn list_posts(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<KindQuery>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let kind = kind_of(&state, &q);
    let heading = kind_heading(&state, &kind);
    let now = { let c = state.db(); db::now_utc(&c) };
    let search = q.q.as_deref().unwrap_or("").trim().to_lowercase();
    let status_filter = match q.status.as_deref() {
        Some("publish") => "publish", Some("draft") => "draft",
        Some("scheduled") => "scheduled", _ => "all",
    };
    let all: Vec<Post> = {
        let c = state.db();
        db::list_posts(&c, false).into_iter()
            .filter(|p| p.kind == kind && s.user.can_edit_post(p.author_id)).collect()
    };
    let count = |st: &str| all.iter().filter(|p| st == "all" || p.display_status(&now) == st).count();
    let posts: Vec<&Post> = all.iter().filter(|p|
        (status_filter == "all" || p.display_status(&now) == status_filter)
        && (search.is_empty() || p.title.to_lowercase().contains(&search)
            || p.slug.contains(&search))).collect();
    let tabs: String = [("all","All"),("publish","Published"),("draft","Drafts"),("scheduled","Scheduled")]
        .iter().map(|(k,label)| format!(
            r#"<a class="btn {}" href="/admin/posts?kind={kind}&status={k}">{label} ({})</a>"#,
            if *k == status_filter { "" } else { "ghost" }, count(k))).collect();
    let rows: String = posts.iter().map(|p| {
        let status = p.display_status(&now);
        let when = if status == "scheduled" {
            format!("<br><span class=\"muted\">{}</span>",
                esc(p.publish_at.as_deref().unwrap_or("")))
        } else { String::new() };
        let thumb = if p.featured_image.is_empty() { String::new() } else {
            format!(r#"<img class="thumb" src="{}" alt=""> "#, esc(&p.featured_image)) };
        format!(
        r#"<tr><td><input type="checkbox" name="id_{}" value="1" aria-label="Select {}"></td>
           <td>{thumb}<a href="/admin/posts/{}/edit"><strong>{}</strong></a><br>
           <span class="muted">/{}</span></td>
           <td><span class="badge {status}">{status}</span>{when}</td>
           <td>{}</td><td>{}</td><td class="muted">{}</td>
           <td><form method="post" action="/admin/posts/{}/delete" data-confirm="Are you sure?">
             <input type="hidden" name="csrf" value="{}">
             <button class="btn danger" type="submit">Delete</button></form></td></tr>"#,
        p.id, esc(&p.title), p.id, esc(&p.title), esc(&p.slug),
        esc(&p.categories.join(", ")), esc(&p.tags.join(", ")),
        esc(p.created_at.get(..10).unwrap_or("")), p.id, s.csrf)
    }).collect();
    layout(&heading, Some(&s.user), &s.csrf, &format!(
        r#"<h1>{}</h1><p><a class="btn" href="/admin/posts/new?kind={kind}">+ New entry</a></p>
           <div class="tabs">{tabs}</div>
           <form method="get" action="/admin/posts" class="editor-bar">
             <input type="hidden" name="kind" value="{kind}">
             <input type="search" name="q" value="{}" placeholder="Search titles…" style="max-width:320px;margin:0">
             <button class="btn ghost" type="submit">Search</button></form>
           <form method="post" action="/admin/posts/bulk">
           <input type="hidden" name="csrf" value="{}">
           <input type="hidden" name="kind" value="{kind}">
           <div class="editor-bar"><label>Bulk action</label>
             <select name="action"><option value="publish">Publish</option>
             <option value="draft">Move to draft</option>
             <option value="delete">Delete</option></select>
             <button class="btn ghost" type="submit" data-confirm="Apply to selected?">Apply</button></div>
           <div class="card"><table><tr><th></th><th>Title</th><th>Status</th><th>Categories</th><th>Tags</th><th>Date</th><th></th></tr>
           {rows}</table>{}</div></form>"#,
        esc(&heading), esc(q.q.as_deref().unwrap_or("")), s.csrf,
        if posts.is_empty() { "<p class=\"muted\">Nothing here yet. Rusty is waiting.</p>" } else { "" }
    )).into_response()
}

#[derive(Deserialize)]
pub struct BulkForm {
    #[serde(default)] csrf: String, #[serde(default)] kind: String,
    action: String,
    #[serde(flatten)] extra: std::collections::HashMap<String, String>,
}
pub async fn bulk_posts(State(state): State<AppState>, headers: HeaderMap,
                        Form(f): Form<BulkForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if !["publish", "draft", "delete"].contains(&f.action.as_str()) {
        return forbidden("Unknown bulk action.");
    }
    let kind = clean_kind(&state, &f.kind);
    {
        let c = state.db();
        let ids: Vec<i64> = f.extra.keys()
            .filter_map(|k| k.strip_prefix("id_")?.parse().ok()).take(200).collect();
        for id in &ids {
            // Only posts this user may edit; others are silently skipped.
            let Some(p) = db::get_post(&c, *id) else { continue };
            if !s.user.can_edit_post(p.author_id) || p.kind != kind { continue; }
            match f.action.as_str() {
                "delete" => { c.execute("DELETE FROM posts WHERE id=?1", [id]).ok(); }
                st => { c.execute("UPDATE posts SET status=?1,updated_at=datetime('now') WHERE id=?2",
                                  rusqlite::params![st, id]).ok(); }
            }
        }
    }
    redirect(&format!("/admin/posts?kind={kind}"))
}

fn capitalize(s: &str) -> String {
    let mut ch = s.chars();
    ch.next().map(|c| c.to_ascii_uppercase().to_string() + ch.as_str()).unwrap_or_default()
}

fn post_form(s: &auth::Session, kind: &str, p: Option<&Post>, revisions: &[db::Revision], media: &[(String, String, String)], cats_all: &[String], tags_all: &[String]) -> String {
    let (action, title, slug, content, status, _cats, tags, heading) = match p {
        Some(p) => (format!("/admin/posts/{}/edit", p.id), p.title.clone(), p.slug.clone(),
                    p.content.clone(), p.status.clone(), p.categories.join(", "),
                    p.tags.join(", "), format!("Edit {kind}")),
        None => ("/admin/posts/new".into(), String::new(), String::new(), String::new(),
                 "publish".into(), String::new(), String::new(), format!("New {kind}")),
    };
    let sel = |v: &str| if status == v { " selected" } else { "" };
    let publish_at = p.and_then(|p| p.publish_at.clone()).unwrap_or_default()
        .replace(' ', "T");
    let publish_at = publish_at.strip_suffix(":00").unwrap_or(&publish_at).to_string();
    let meta_text = p.map(|p| p.meta.iter().map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>().join("\n")).unwrap_or_default();
    let rev_html = match p {
        Some(p) if !revisions.is_empty() => {
            let rows: String = revisions.iter().map(|r| format!(
                r#"<tr><td>{}</td><td>{}</td><td><span class="badge {}">{}</span></td>
                   <td><form method="post" action="/admin/posts/{}/revisions/{}/restore" data-confirm="Restore this revision?">
                     <input type="hidden" name="csrf" value="{}">
                     <button class="btn ghost" type="submit">Restore</button></form></td></tr>"#,
                esc(&r.created_at), esc(&r.title), esc(&r.status), esc(&r.status),
                p.id, r.id, s.csrf)).collect();
            format!(r#"<div class="card"><h2>Revisions</h2>
                <p class="muted">Previous versions, newest first. Restoring saves the current version as a revision first.</p>
                <table><tr><th>Saved (UTC)</th><th>Title</th><th>Status</th><th></th></tr>{rows}</table></div>"#)
        }
        _ => String::new(),
    };
    let initial_blocks = serde_json::to_string(&blocks::editor_blocks(
        p.map(|p| p.blocks_json.as_str()).unwrap_or(""), &content))
        .unwrap_or_else(|_| "[]".into());
    let initial_editorjs = serde_json::to_string(&blocks::blocks_to_editorjs(
        &blocks::editor_blocks(p.map(|p| p.blocks_json.as_str()).unwrap_or(""), &content)))
        .unwrap_or_else(|_| "{\"blocks\":[]}".into());
    let media_options: String = media.iter().map(|(file, name, _)| format!(
        r#"<option value="/uploads/{}">{}</option>"#, esc(file), esc(name))).collect();
    let featured = p.map(|p| p.featured_image.clone()).unwrap_or_default();
    let mut featured_grid = format!(
        r#"<label><input type="radio" name="featured_image" value=""{}> — none —</label>"#,
        if featured.is_empty() { " checked" } else { "" });
    if !featured.is_empty() && !featured.starts_with("/uploads/") {
        featured_grid += &format!(
            r#"<label><input type="radio" name="featured_image" value="{}" checked> {} (current)</label>"#,
            esc(&featured), esc(&featured));
    }
    for (file, name, thumb) in media {
        let url = format!("/uploads/{file}");
        let src = if thumb.is_empty() { file } else { thumb };
        featured_grid += &format!(
            r#"<label class="media-card"><input type="radio" name="featured_image" value="{}"{}><img src="/uploads/{}" alt="{}" loading="lazy"><span>{}</span></label>"#,
            esc(&url), if url == featured { " checked" } else { "" },
            esc(src), esc(name), esc(name));
    }
    let cat_checks: String = cats_all.iter().map(|c| {
        let on = p.map(|p| p.categories.iter().any(|x| x.eq_ignore_ascii_case(c))).unwrap_or(false);
        format!(r#"<label><input type="checkbox" name="category_checks" value="{}"{}> {}</label>"#,
            esc(c), if on { " checked" } else { "" }, esc(c))
    }).collect();
    let tag_list: String = tags_all.iter().map(|t|
        format!(r#"<option value="{}">"#, esc(t))).collect();
    let featured_preview = if featured.is_empty() { String::new() } else {
        format!(r#"<p><img src="{}" alt="Featured image preview" style="max-width:320px;border-radius:12px"></p>"#, esc(&featured))
    };
    let comments_checked = if p.map(|p| p.comments_open).unwrap_or(kind != "page") { " checked" } else { "" };
    format!(r#"<h1>{heading}</h1><div class="card">
      <form method="post" action="{action}">
      <input type="hidden" name="csrf" value="{}"><input type="hidden" name="kind" value="{kind}">
      <div class="sticky-bar"><strong>{heading}</strong><span class="spacer"></span>
        <a class="btn ghost" href="/admin/posts?kind={kind}">Cancel</a>
        <button class="btn" type="submit">Save {kind}</button></div>
      <label>Title</label><input name="title" required value="{}">
      <label>Slug <span class="muted">(blank = from title)</span></label><input name="slug" value="{}">
      <label>Content</label>
      <input type="hidden" name="editor_mode" id="editor-mode" value="raw">
      <input type="hidden" name="blocks_json" id="blocks-json" value="{}">
      <input type="hidden" name="editorjs_json" id="editorjs-json" value="">
      <textarea id="editorjs-initial" hidden aria-hidden="true">{initial_editorjs}</textarea>
      <div class="editor-tabs" role="tablist">
        <button type="button" id="tab-visual" class="active">Visual editor</button>
        <button type="button" id="tab-raw">Raw HTML</button>
      </div>
      <div id="editorjs-wrap" hidden><div id="editorjs"></div>
        <p class="muted">Click and type. Press + or / for blocks; select text for bold, links and more.</p></div>
      <div id="block-editor" hidden>
        <div id="blocks"></div>
        <div class="editor-bar">
          <label for="add-block-type">Add block</label>
          <select id="add-block-type">
            <option value="paragraph">Paragraph</option><option value="heading">Heading</option>
            <option value="image">Image</option><option value="list">List</option>
            <option value="quote">Quote</option><option value="code">Code</option>
            <option value="button">Button</option><option value="columns">Columns</option>
            <option value="form">Form embed</option><option value="gallery">Gallery</option></select>
          <button class="btn ghost" type="button" id="add-block">+ Add</button>
          <button class="btn ghost" type="button" id="toggle-raw">Raw HTML</button>
        </div>
        <p class="muted">Move blocks with ↑ ↓ buttons (keyboard friendly).</p>
      </div>
      <div id="raw-wrap">
        <label>Raw HTML <span class="muted">(fallback editor; used when JavaScript is off)</span></label>
        <textarea name="content" id="raw-content" rows="12">{}</textarea>
        <button class="btn ghost" type="button" id="toggle-blocks" hidden>Block editor</button>
      </div>
      <select id="media-options" hidden aria-hidden="true"><option value="">Choose from media library…</option>{}</select>
      <script src="/admin-assets/editorjs.js"></script>
      <script src="/admin-editor.js"></script>
      <label>Featured image <span class="muted">(pick by sight)</span></label>
      <div class="media-grid">{featured_grid}</div>
      {featured_preview}
      <label><input type="checkbox" name="comments_open" value="1"{comments_checked}> Allow comments</label>
      <label>Status</label><select name="status">
        <option value="publish"{}>Publish</option><option value="draft"{}>Draft</option></select>
      <label>Categories</label>
      <div class="cat-checks">{cat_checks}</div>
      <label>More categories <span class="muted">(comma separated, new ones are created)</span></label>
      <input name="categories" value="" placeholder="News, Rust">
      <label>Tags <span class="muted">(comma separated)</span></label>
      <input name="tags" value="{}" placeholder="cms, wasm" list="tag-suggestions">
      <datalist id="tag-suggestions">{tag_list}</datalist>
      <label>Publish at <span class="muted">(UTC, blank = immediately; future date = scheduled)</span></label>
      <input name="publish_at" type="datetime-local" value="{}">
      <label>SEO title <span class="muted">(blank = post title)</span></label>
      <input name="seo_title" maxlength="300" value="{}">
      <label>SEO description <span class="muted">(blank = excerpt)</span></label>
      <textarea name="seo_description" rows="2" maxlength="500">{}</textarea>
      <label>Language <span class="muted">(e.g. en, fi, sv — must be in Settings → languages)</span></label>
      <input name="lang" maxlength="8" value="{}">
      <label>Translation group <span class="muted">(same code on each language version links them; blank = unlinked)</span></label>
      <input name="translation_group" maxlength="64" value="{}">
      <label>Custom fields <span class="muted">(one key=value per line; keys starting with _ stay private)</span></label>
      <textarea name="meta" rows="4" placeholder="price=49\n_internal_note=secret">{}</textarea>
      <button class="btn" type="submit">Save {kind}</button>
      <a class="btn ghost" href="/admin/posts?kind={kind}">Cancel</a>
      </form></div>{rev_html}"#,
        s.csrf, esc(&title), esc(&slug), esc(&initial_blocks), esc(&content), media_options,
        sel("publish"), sel("draft"), esc(&tags),
        esc(&publish_at),
        esc(p.map(|p| p.seo_title.as_str()).unwrap_or("")),
        esc(p.map(|p| p.seo_description.as_str()).unwrap_or("")),
        esc(p.map(|p| p.lang.as_str()).unwrap_or("en")),
        esc(p.map(|p| p.translation_group.as_str()).unwrap_or("")),
        esc(&meta_text), initial_editorjs = esc(&initial_editorjs))
}

pub async fn new_post_form(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<KindQuery>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let kind = kind_of(&state, &q);
    let media = media_options(&state);
    let (cats, tags) = term_names(&state);
    layout(&format!("New {kind}"), Some(&s.user), &s.csrf, &post_form(&s, &kind, None, &[], &media, &cats, &tags)).into_response()
}

fn media_options(state: &AppState) -> Vec<(String, String, String)> {
    let c = state.db();
    let mut st = match c.prepare(
        "SELECT filename,original_name,thumb_filename FROM media ORDER BY id DESC LIMIT 200") {
        Ok(s) => s, Err(_) => return vec![],
    };
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map(|rows| rows.filter_map(|x| x.ok()).collect()).unwrap_or_default()
}

fn term_names(state: &AppState) -> (Vec<String>, Vec<String>) {
    let c = state.db();
    (db::list_terms(&c, "category").into_iter().map(|(_, n, _)| n).collect(),
     db::list_terms(&c, "tag").into_iter().map(|(_, n, _)| n).collect())
}

/// Resolve submitted content: block mode renders validated blocks and
/// caches HTML; corrupt blocks JSON falls back to the raw HTML field so
/// words are never lost. Raw mode clears blocks unless content is
/// unchanged (no-JS save of other fields keeps the block structure).
fn resolve_content(f: &PostForm, existing: Option<&Post>) -> (String, String) {
    if f.editor_mode.as_deref() == Some("editorjs") {
        if let Some(raw) = f.editorjs_json.as_deref().filter(|b| !b.trim().is_empty()) {
            if let Ok(parsed) = blocks::blocks_from_editorjs(raw) {
                let normalized = serde_json::to_string(&parsed).unwrap_or_default();
                return (blocks::render_blocks(&parsed), normalized);
            }
        }
        return (db::sanitize_html(&f.content), String::new());
    }
    if f.editor_mode.as_deref() == Some("blocks") {
        if let Some(raw) = f.blocks_json.as_deref().filter(|b| !b.trim().is_empty()) {
            if let Ok(parsed) = blocks::parse_blocks(raw) {
                let normalized = serde_json::to_string(&parsed).unwrap_or_default();
                return (blocks::render_blocks(&parsed), normalized);
            }
        }
        return (db::sanitize_html(&f.content), String::new());
    }
    let html = db::sanitize_html(&f.content);
    let keep = existing.filter(|p| p.content == html)
        .map(|p| p.blocks_json.clone()).unwrap_or_default();
    (html, keep)
}

pub struct PostForm {
    csrf: String, kind: String, title: String, slug: String, content: String,
    status: String, categories: String, tags: String,
    /// None (field absent) preserves the stored value on update; Some("") clears.
    publish_at: Option<String>,
    meta: Option<String>,
    seo_title: Option<String>,
    seo_description: Option<String>,
    editor_mode: Option<String>,
    blocks_json: Option<String>,
    editorjs_json: Option<String>,
    lang: Option<String>,
    translation_group: Option<String>,
    featured_image: Option<String>,
    comments_open: Option<String>,
    /// Checked category boxes, in submission order; absent = empty.
    category_checks: Vec<String>,
}

/// Manual Deserialize: serde_urlencoded + derive cannot represent a
/// checkbox group. One checked box (`category_checks=News`) is a plain
/// string, so a `Vec<String>` field 422s ("invalid type: string,
/// expected a sequence"); several checked boxes are repeated fields,
/// which derive rejects as a duplicate field unless the target consumes
/// a sequence. Collect every `category_checks` occurrence here; all
/// other fields behave as the derive did (required fields must be
/// present, duplicates are an error, unknown fields are ignored).
impl<'de> Deserialize<'de> for PostForm {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: serde::Deserializer<'de> {
        struct PostFormVisitor;
        impl<'de> serde::de::Visitor<'de> for PostFormVisitor {
            type Value = PostForm;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a post form")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self, mut map: A) -> Result<PostForm, A::Error> {
                let mut csrf: Option<String> = None;
                let mut kind: Option<String> = None;
                let mut title: Option<String> = None;
                let mut slug: Option<String> = None;
                let mut content: Option<String> = None;
                let mut status: Option<String> = None;
                let mut categories: Option<String> = None;
                let mut tags: Option<String> = None;
                let mut publish_at: Option<String> = None;
                let mut meta: Option<String> = None;
                let mut seo_title: Option<String> = None;
                let mut seo_description: Option<String> = None;
                let mut editor_mode: Option<String> = None;
                let mut blocks_json: Option<String> = None;
                let mut editorjs_json: Option<String> = None;
                let mut lang: Option<String> = None;
                let mut translation_group: Option<String> = None;
                let mut featured_image: Option<String> = None;
                let mut comments_open: Option<String> = None;
                let mut category_checks: Vec<String> = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    macro_rules! set {
                        ($field:ident) => {{
                            if $field.is_some() {
                                return Err(serde::de::Error::duplicate_field(
                                    stringify!($field)));
                            }
                            $field = Some(map.next_value()?);
                        }};
                    }
                    match key.as_str() {
                        "csrf" => set!(csrf),
                        "kind" => set!(kind),
                        "title" => set!(title),
                        "slug" => set!(slug),
                        "content" => set!(content),
                        "status" => set!(status),
                        "categories" => set!(categories),
                        "tags" => set!(tags),
                        "publish_at" => set!(publish_at),
                        "meta" => set!(meta),
                        "seo_title" => set!(seo_title),
                        "seo_description" => set!(seo_description),
                        "editor_mode" => set!(editor_mode),
                        "blocks_json" => set!(blocks_json),
                        "editorjs_json" => set!(editorjs_json),
                        "lang" => set!(lang),
                        "translation_group" => set!(translation_group),
                        "featured_image" => set!(featured_image),
                        "comments_open" => set!(comments_open),
                        "category_checks" => {
                            // Cap the group; assign_terms caps terms at 50.
                            for v in map.next_value::<StringOrVec>()?.0 {
                                if category_checks.len() < 200 {
                                    category_checks.push(v);
                                }
                            }
                        }
                        _ => { let _ = map.next_value::<serde::de::IgnoredAny>()?; }
                    }
                }
                let req = |v: Option<String>, name: &'static str|
                    v.ok_or_else(|| serde::de::Error::missing_field(name));
                Ok(PostForm {
                    csrf: csrf.unwrap_or_default(),
                    kind: req(kind, "kind")?,
                    title: req(title, "title")?,
                    slug: req(slug, "slug")?,
                    content: req(content, "content")?,
                    status: req(status, "status")?,
                    categories: req(categories, "categories")?,
                    tags: req(tags, "tags")?,
                    publish_at, meta, seo_title, seo_description, editor_mode,
                    blocks_json, editorjs_json, lang, translation_group,
                    featured_image, comments_open, category_checks,
                })
            }
        }
        const FIELDS: &[&str] = &["csrf", "kind", "title", "slug", "content",
            "status", "categories", "tags", "publish_at", "meta", "seo_title",
            "seo_description", "editor_mode", "blocks_json", "editorjs_json",
            "lang", "translation_group", "featured_image", "comments_open",
            "category_checks"];
        deserializer.deserialize_struct("PostForm", FIELDS, PostFormVisitor)
    }
}

/// One `category_checks` occurrence: a plain string, or a sequence if a
/// client sends `category_checks[]=…` bracket syntax.
struct StringOrVec(Vec<String>);
impl<'de> Deserialize<'de> for StringOrVec {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: serde::Deserializer<'de> {
        struct OneOrMany;
        impl<'de> serde::de::Visitor<'de> for OneOrMany {
            type Value = StringOrVec;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a string or a sequence of strings")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<StringOrVec, E> {
                Ok(StringOrVec(vec![v.to_string()]))
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<StringOrVec, E> {
                Ok(StringOrVec(vec![v]))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self, mut seq: A) -> Result<StringOrVec, A::Error> {
                let mut out = Vec::new();
                while let Some(v) = seq.next_element::<String>()? { out.push(v); }
                Ok(StringOrVec(out))
            }
        }
        deserializer.deserialize_any(OneOrMany)
    }
}
fn clean_lang_group(f: &PostForm, existing: Option<&Post>) -> Result<(String, String), Response> {
    let lang = f.lang.as_deref().map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| existing.map(|p| p.lang.clone()).unwrap_or_else(|| "en".into()));
    if !db::valid_lang(&lang) {
        return Err(forbidden("Language must look like en, fi or pt-BR."));
    }
    let group = f.translation_group.as_deref().map(|v| v.trim().to_string())
        .unwrap_or_else(|| existing.map(|p| p.translation_group.clone()).unwrap_or_default());
    if group.len() > 64 || !group.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) {
        return Err(forbidden("Translation group: letters, numbers, - and _ (max 64)."));
    }
    Ok((lang, group))
}

fn clean_kind(state: &AppState, k: &str) -> String {
    let c = state.db();
    if db::kind_exists(&c, k) { k.to_string() } else { "post".into() }
}

/// Parse `YYYY-MM-DDTHH:MM[:SS]` (datetime-local) -> normalized UTC string.
/// Strict calendar validation (no Feb 31 silently rolling into March).
pub fn parse_publish_at(raw: &str) -> Result<Option<String>, Response> {
    let raw = raw.trim();
    if raw.is_empty() { return Ok(None); }
    let bad = || forbidden("Publish date must look like 2026-12-24T09:00 (UTC).");
    let (date, time) = raw.split_once('T').ok_or_else(bad)?;
    let d: Vec<&str> = date.split('-').collect();
    let t: Vec<&str> = time.split(':').collect();
    if d.len() != 3 || !(2..=3).contains(&t.len()) { return Err(bad()); }
    let num = |x: &str, len: usize| -> Option<u32> {
        if x.len() == len && x.bytes().all(|b| b.is_ascii_digit()) { x.parse().ok() } else { None }
    };
    let (y, mo, da) = (num(d[0], 4), num(d[1], 2), num(d[2], 2));
    let (h, mi) = (num(t[0], 2), num(t[1], 2));
    let sec = if t.len() == 3 { num(t[2], 2) } else { Some(0) };
    let (Some(y), Some(mo), Some(da), Some(h), Some(mi), Some(sec)) = (y, mo, da, h, mi, sec)
        else { return Err(bad()) };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&mo)
        || da < 1 || da > days[(mo - 1) as usize] || h > 23 || mi > 59 || sec > 59 {
        return Err(bad());
    }
    Ok(Some(format!("{y:04}-{mo:02}-{da:02} {h:02}:{mi:02}:{sec:02}")))
}

/// Parse custom-fields textarea: `key=value` per line. Keys are
/// [A-Za-z0-9_-]{1,64} (leading _ = private), values capped, max 50 fields.
pub fn parse_meta(raw: &str) -> Result<std::collections::BTreeMap<String, String>, Response> {
    let mut out = std::collections::BTreeMap::new();
    for line in raw.lines().map(|l| l.trim()).filter(|l| !l.is_empty()) {
        let Some((k, v)) = line.split_once('=') else {
            return Err(forbidden("Custom fields must be one key=value per line."));
        };
        let (k, v) = (k.trim(), v.trim());
        if k.is_empty() || k.chars().count() > 64
            || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            return Err(forbidden("Custom field keys may use letters, numbers, _ and - (max 64)."));
        }
        if v.chars().count() > 2000 {
            return Err(forbidden("Custom field values are capped at 2000 characters."));
        }
        out.insert(k.to_string(), v.to_string());
        if out.len() > 50 { return Err(forbidden("At most 50 custom fields.")); }
    }
    Ok(out)
}
fn clean_featured(f: &PostForm, existing: Option<&Post>) -> Result<String, Response> {
    match &f.featured_image {
        None => Ok(existing.map(|p| p.featured_image.clone()).unwrap_or_default()),
        Some(v) => {
            let v = v.trim();
            if v.is_empty() { return Ok(String::new()); }
            // Media-library uploads, plus the built-in theme's embedded
            // sample covers (seeded featured images must survive an edit).
            let ok = ((v.starts_with("/uploads/") || v.starts_with("/theme-assets/assets/"))
                && !v.contains("..")
                && v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c,'/'|'-'|'_'|'.')))
                || ((v.starts_with("https://") || v.starts_with("http://"))
                    && v.len() <= 500 && !v.chars().any(|c| c.is_whitespace() || c.is_control()
                        || matches!(c,'"'|'\''|'<'|'>')));
            if ok { Ok(v.to_string()) } else { Err(forbidden("Featured image must be a media-library image or an http(s) URL.")) }
        }
    }
}
fn clean_status(s: &str) -> &'static str { if s == "draft" { "draft" } else { "publish" } }

fn validate_post(f: &PostForm) -> Result<(), Response> {
    if f.title.trim().is_empty() { return Err(forbidden("Title is required.")); }
    if f.title.chars().count() > 300 { return Err(forbidden("Title is too long (max 300 characters).")); }
    if f.content.len() > 1_000_000 { return Err(forbidden("Content is too large (max 1 MB).")); }
    if f.blocks_json.as_deref().is_some_and(|b| b.len() > blocks::MAX_BLOCKS_JSON) {
        return Err(forbidden("Blocks are too large (max 512 KB)."));
    }
    if f.slug.chars().count() > 200 { return Err(forbidden("Slug is too long.")); }
    if f.seo_title.as_deref().is_some_and(|v| v.chars().count() > 300) {
        return Err(forbidden("SEO title is too long (max 300 characters)."));
    }
    if f.seo_description.as_deref().is_some_and(|v| v.chars().count() > 500) {
        return Err(forbidden("SEO description is too long (max 500 characters)."));
    }
    Ok(())
}

fn merged_categories(f: &PostForm) -> String {
    let mut v: Vec<String> = f.category_checks.iter().map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty()).collect();
    for c in f.categories.split(',').map(|c| c.trim()).filter(|c| !c.is_empty()) {
        if !v.iter().any(|x| x.eq_ignore_ascii_case(c)) { v.push(c.to_string()); }
    }
    v.join(", ")
}

pub async fn create_post(State(state): State<AppState>, headers: HeaderMap, Form(f): Form<PostForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let kind = clean_kind(&state, &f.kind);
    if let Err(r) = validate_post(&f) { return r; }
    let publish_at = match parse_publish_at(f.publish_at.as_deref().unwrap_or("")) {
        Ok(v) => v, Err(r) => return r,
    };
    let meta = match parse_meta(f.meta.as_deref().unwrap_or("")) {
        Ok(v) => v, Err(r) => return r,
    };
    let published_event;
    {
        let c = state.db();
        let base = if f.slug.trim().is_empty() { db::slugify(&f.title) } else { db::slugify(&f.slug) };
        let slug = db::unique_slug(&c, &base, 0);
        let (content_html, blocks_json) = resolve_content(&f, None);
        let (lang, group) = match clean_lang_group(&f, None) { Ok(v) => v, Err(r) => return r };
        let featured = match clean_featured(&f, None) { Ok(v) => v, Err(r) => return r };
        let comments_open = if f.featured_image.is_some() { f.comments_open.is_some() } else { kind != "page" } as i64;
        if c.execute("INSERT INTO posts(slug,title,content,kind,status,author_id,publish_at,seo_title,seo_description,blocks_json,lang,translation_group,featured_image,comments_open) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                  rusqlite::params![slug, f.title.trim(), content_html, kind, clean_status(&f.status), s.user.id, publish_at,
                      f.seo_title.as_deref().unwrap_or("").trim(),
                      f.seo_description.as_deref().unwrap_or("").trim(), blocks_json, lang, group, featured, comments_open]).is_err() {
            return forbidden("Could not save the post.");
        }
        let id = c.last_insert_rowid();
        db::assign_terms(&c, id, &merged_categories(&f), &f.tags);
        db::set_meta(&c, id, &meta);
        let now = db::now_utc(&c);
        published_event = (clean_status(&f.status) == "publish"
            && publish_at.as_deref().is_none_or(|d| d <= now.as_str()))
            .then(|| serde_json::json!({"post": {"id": id, "slug": slug,
                "title": f.title.trim(), "kind": kind}}));
    }
    if let Some(payload) = published_event {
        plugin::fire_hook(&state, "post_published", payload);
    }
    redirect(&format!("/admin/posts?kind={kind}"))
}

pub async fn edit_post_form(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let (post, revisions) = {
        let c = state.db();
        (db::get_post(&c, id), db::list_revisions(&c, id))
    };
    let media = media_options(&state);
    let (cats, tags) = term_names(&state);
    match post {
        Some(p) if s.user.can_edit_post(p.author_id) =>
            layout("Edit", Some(&s.user), &s.csrf, &post_form(&s, &p.kind.clone(), Some(&p), &revisions, &media, &cats, &tags)).into_response(),
        Some(_) => (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response(),
        None => (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response(),
    }
}

pub async fn update_post(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>, Form(f): Form<PostForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if let Err(r) = validate_post(&f) { return r; }
    let publish_at = match &f.publish_at {
        Some(raw) => match parse_publish_at(raw) { Ok(v) => Some(v), Err(r) => return r },
        None => None, // absent field: preserve stored schedule
    };
    let meta = match &f.meta {
        Some(raw) => match parse_meta(raw) { Ok(v) => Some(v), Err(r) => return r },
        None => None,
    };
    let kind;
    let published_event;
    {
        let c = state.db();
        let existing = match db::get_post(&c, id) {
            Some(p) if s.user.can_edit_post(p.author_id) => p,
            _ => return (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response(),
        };
        kind = existing.kind.clone(); // kind is immutable; ignore the form value
        let base = if f.slug.trim().is_empty() { db::slugify(&f.title) } else { db::slugify(&f.slug) };
        let slug = db::unique_slug(&c, &base, id);
        let new_title = f.title.trim().to_string();
        let (new_content, new_blocks) = resolve_content(&f, Some(&existing));
        let new_status = clean_status(&f.status);
        let new_publish = publish_at.clone().unwrap_or_else(|| existing.publish_at.clone());
        // Snapshot the previous version as a revision when anything changed.
        if existing.title != new_title || existing.content != new_content
            || existing.slug != slug || existing.status != new_status
            || existing.publish_at != new_publish {
            db::save_revision(&c, &existing);
        }
        let new_seo_title = f.seo_title.as_deref().map(|v| v.trim().to_string())
            .unwrap_or_else(|| existing.seo_title.clone());
        let new_seo_desc = f.seo_description.as_deref().map(|v| v.trim().to_string())
            .unwrap_or_else(|| existing.seo_description.clone());
        let (lang, group) = match clean_lang_group(&f, Some(&existing)) { Ok(v) => v, Err(r) => return r };
        let featured = match clean_featured(&f, Some(&existing)) { Ok(v) => v, Err(r) => return r };
        // Checkbox absent in a full editor submit = off; but API-ish submits
        // without featured_image field keep existing comments setting.
        let comments_open = if f.featured_image.is_some() {
            f.comments_open.is_some() as i64
        } else { existing.comments_open as i64 };
        if c.execute("UPDATE posts SET slug=?1,title=?2,content=?3,status=?4,publish_at=?5,seo_title=?6,seo_description=?7,blocks_json=?8,lang=?9,translation_group=?10,featured_image=?11,comments_open=?12,updated_at=datetime('now') WHERE id=?13",
                  rusqlite::params![slug, new_title, new_content, new_status, new_publish, new_seo_title, new_seo_desc, new_blocks, lang, group, featured, comments_open, id]).is_err() {
            return forbidden("Could not save the post.");
        }
        db::assign_terms(&c, id, &merged_categories(&f), &f.tags);
        if let Some(meta) = &meta { db::set_meta(&c, id, meta); }
        let now = db::now_utc(&c);
        let was_visible = existing.status == "publish"
            && existing.publish_at.as_deref().is_none_or(|d| d <= now.as_str());
        let is_visible = new_status == "publish"
            && new_publish.as_deref().is_none_or(|d| d <= now.as_str());
        published_event = (!was_visible && is_visible)
            .then(|| serde_json::json!({"post": {"id": id, "slug": slug,
                "title": new_title, "kind": kind}}));
    }
    if let Some(payload) = published_event {
        plugin::fire_hook(&state, "post_published", payload);
    }
    redirect(&format!("/admin/posts?kind={kind}"))
}

pub async fn delete_post(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let kind = {
        let c = state.db();
        let existing = match db::get_post(&c, id) { Some(p) => p, None => return redirect("/admin/posts") };
        if !s.user.can_edit_post(existing.author_id) {
            return (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response();
        }
        c.execute("DELETE FROM posts WHERE id=?1", [id]).ok();
        existing.kind
    };
    redirect(&format!("/admin/posts?kind={kind}"))
}

// ---------- categories / tags ----------
fn terms_page(state: &AppState, headers: &HeaderMap, table: &str, label: &str) -> Response {
    let s = match require(state, headers) { Ok(s) => s, Err(r) => return r };
    let rows: String = {
        let c = state.db();
        let mut st = c.prepare(&format!("SELECT id,name,slug FROM {table} ORDER BY name")).unwrap();
        let items: Vec<(i64, String, String)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap().filter_map(|x| x.ok()).collect();
        items.iter().map(|(id, name, slug)| format!(
            r#"<tr><td><strong>{}</strong></td><td class="muted">{}</td>
               <td><form method="post" action="/admin/{table}/{id}/delete" data-confirm="Are you sure?">
                 <input type="hidden" name="csrf" value="{}">
                 <button class="btn danger" type="submit">Delete</button></form></td></tr>"#,
            esc(name), esc(slug), s.csrf)).collect()
    };
    let add_form = if s.user.can_manage_terms() { format!(
        r#"<div class="card"><form method="post" action="/admin/{table}">
             <input type="hidden" name="csrf" value="{}">
             <label>New {}</label><input name="name" required placeholder="Name">
             <button class="btn" type="submit">Add</button></form></div>"#,
        s.csrf, if label == "Categories" { "category".to_string() } else { "tag".to_string() }) } else { String::new() };
    layout(label, Some(&s.user), &s.csrf, &format!(
        r#"<h1>{label}</h1>{add_form}
           <div class="card"><table><tr><th>Name</th><th>Slug</th><th></th></tr>{rows}</table></div>"#)).into_response()
}

#[derive(Deserialize)]
pub struct TermForm { #[serde(default)] csrf: String, name: String }

fn create_term(state: &AppState, headers: &HeaderMap, table: &str, f: &TermForm) -> Response {
    let s = match require(state, headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if !s.user.can_manage_terms() { return forbidden("Only editors and admins manage terms here (authors add them via the post form)."); }
    let name = f.name.trim();
    if !name.is_empty() && name.chars().count() <= 100 {
        let c = state.db();
        c.execute(&format!("INSERT OR IGNORE INTO {table}(slug,name) VALUES(?1,?2)"),
                  rusqlite::params![db::slugify(name), name]).ok();
    }
    redirect(&format!("/admin/{table}"))
}

fn delete_term(state: &AppState, headers: &HeaderMap, table: &str, id: i64, f: &CsrfForm) -> Response {
    let s = match require(state, headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if !s.user.can_manage_terms() { return forbidden("Only editors and admins manage terms."); }
    { let c = state.db();
      c.execute(&format!("DELETE FROM {table} WHERE id=?1"), [id]).ok(); }
    redirect(&format!("/admin/{table}"))
}

pub async fn categories(State(st): State<AppState>, h: HeaderMap) -> Response { terms_page(&st, &h, "categories", "Categories") }
pub async fn tags(State(st): State<AppState>, h: HeaderMap) -> Response { terms_page(&st, &h, "tags", "Tags") }
pub async fn create_category(State(st): State<AppState>, h: HeaderMap, Form(f): Form<TermForm>) -> Response { create_term(&st, &h, "categories", &f) }
pub async fn create_tag(State(st): State<AppState>, h: HeaderMap, Form(f): Form<TermForm>) -> Response { create_term(&st, &h, "tags", &f) }
pub async fn delete_category(State(st): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response { delete_term(&st, &h, "categories", id, &f) }
pub async fn delete_tag(State(st): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response { delete_term(&st, &h, "tags", id, &f) }

// ---------- media ----------
pub async fn media_page(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<KindQuery>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    #[allow(clippy::type_complexity)]
    let items: Vec<(i64, String, String, String, i64, Option<i64>, i64, i64, String, String)> = {
        let c = state.db();
        let mut st = c.prepare("SELECT id,filename,original_name,mime,size,uploaded_by,width,height,thumb_filename,alt_text FROM media ORDER BY id DESC").unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?)))
            .unwrap().filter_map(|x| x.ok()).collect()
    };
    let search = q.q.as_deref().unwrap_or("").trim().to_lowercase();
    let items: Vec<_> = items.into_iter().filter(|i| search.is_empty()
        || i.2.to_lowercase().contains(&search) || i.9.to_lowercase().contains(&search)).collect();
    let cards: String = items.iter().map(|(id, file, orig, mime, size, owner, w, h, thumb, alt)| {
        let preview = if mime.starts_with("image/") {
            let src = if thumb.is_empty() { file } else { thumb };
            format!(r#"<img src="/uploads/{}" alt="{}" loading="lazy">"#, esc(src), esc(if alt.is_empty() { orig } else { alt }))
        } else { r#"<div class="card" style="text-align:center">No screenshot</div>"#.to_string() };
        let del = if s.user.can_edit_post(*owner) { format!(
            r#"<form method="post" action="/admin/media/{id}/delete" data-confirm="Are you sure?">
              <input type="hidden" name="csrf" value="{}">
              <button class="btn danger" type="submit">Delete</button></form>"#, s.csrf) } else { String::new() };
        let alt_form = if s.user.can_edit_post(*owner) { format!(
            r#"<form method="post" action="/admin/media/{id}/alt">
               <input type="hidden" name="csrf" value="{}">
               <label>Alt text</label>
               <input name="alt_text" value="{}" maxlength="300" placeholder="Describe the image">
               <button class="btn ghost" type="submit">Save alt</button></form>"#,
            s.csrf, esc(alt)) } else { String::new() };
        format!(r#"<div class="media-card">{preview}<div><a href="/uploads/{f}">{o}</a></div>
            <div class="muted">{mime} · {size} bytes{}</div>
            <p><button class="btn ghost" type="button" data-copy="/uploads/{f}">Copy URL</button></p>
            {alt_form}{del}</div>"#,
            if *w > 0 { format!(" · {w}×{h}") } else { String::new() },
            f = esc(file), o = esc(orig))
    }).collect();
    layout("Media", Some(&s.user), &s.csrf, &format!(
        r#"<h1>Media library</h1><div class="card">
           <form method="post" action="/admin/media" enctype="multipart/form-data">
             <input type="hidden" name="csrf" value="{}">
             <label>Upload file <span class="muted">(images, PDF, text · max 10 MB)</span></label>
             <input type="file" name="file" required>
             <button class="btn" type="submit">Upload</button></form></div>
           <form method="get" action="/admin/media" class="editor-bar">
             <input type="search" name="q" value="{}" placeholder="Search media…" style="max-width:320px;margin:0">
             <button class="btn ghost" type="submit">Search</button></form>
           <div class="card"><div class="media-grid">{cards}</div>{}</div>"#,
        s.csrf, esc(q.q.as_deref().unwrap_or("")),
        if items.is_empty() { "<p class=\"muted\">No media found.</p>" } else { "" }
    )).into_response()
}

#[derive(Deserialize)]
pub struct AltForm { #[serde(default)] csrf: String, #[serde(default)] alt_text: String }
pub async fn save_media_alt(State(state): State<AppState>, headers: HeaderMap,
                            Path(id): Path<i64>, Form(f): Form<AltForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let alt = f.alt_text.trim();
    if alt.chars().count() > 300 {
        return forbidden("Alt text is too long (max 300 characters).");
    }
    let c = state.db();
    let owner: Option<Option<i64>> = c.query_row(
        "SELECT uploaded_by FROM media WHERE id=?1", [id], |r| r.get(0)).ok();
    match owner {
        Some(o) if s.user.can_edit_post(o) => {
            c.execute("UPDATE media SET alt_text=?1 WHERE id=?2",
                      rusqlite::params![alt, id]).ok();
            redirect("/admin/media")
        }
        _ => (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response(),
    }
}

const ALLOWED_EXT: &[&str] = &["png", "jpg", "jpeg", "gif", "webp", "svg", "pdf", "txt"];

fn mime_for_ext(ext: &str) -> &'static str {
    match ext {
        "png" => "image/png", "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif", "webp" => "image/webp",
        "svg" => "image/svg+xml", "pdf" => "application/pdf",
        _ => "text/plain; charset=utf-8",
    }
}

pub async fn upload_media(State(state): State<AppState>, headers: HeaderMap, mut mp: Multipart) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    // Buffer the file; only persist after CSRF is verified (field order is attacker-controlled).
    let (mut csrf_ok, mut pending): (bool, Option<(String, String, axum::body::Bytes)>) = (false, None);
    loop {
        let field = match mp.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(_) => return forbidden("Upload failed or file too large."),
        };
        match field.name() {
            Some("csrf") => { csrf_ok = field.text().await.map(|t| auth::ct_eq(&t, &s.csrf)).unwrap_or(false); }
            Some("file") => {
                if pending.is_some() { return forbidden("Upload one file at a time."); }
                let original: String = field.file_name().unwrap_or("upload").chars().take(200).collect();
                let ext = original.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
                if !original.contains('.') || !ALLOWED_EXT.contains(&ext.as_str()) {
                    return forbidden("That file type is not allowed.");
                }
                // Stream with a hard cap instead of buffering unbounded input.
                let mut field = field;
                let mut data = Vec::new();
                loop {
                    match field.chunk().await {
                        Ok(Some(chunk)) => {
                            if data.len() + chunk.len() > 10 * 1024 * 1024 {
                                return forbidden("File is over 10 MB.");
                            }
                            data.extend_from_slice(&chunk);
                        }
                        Ok(None) => break,
                        Err(_) => return forbidden("Upload failed."),
                    }
                }
                if data.is_empty() { return forbidden("That file is empty."); }
                // MIME is derived server-side from the extension, never trusted from the client.
                pending = Some((original, mime_for_ext(&ext).to_string(), data.into()));
            }
            _ => {}
        }
    }
    if !csrf_ok {
        return forbidden("Bad CSRF token. Reload the form and try again.");
    }
    let (original, mime, data) = match pending {
        Some(p) => p,
        None => return forbidden("No file was uploaded."),
    };
    let ext = original.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let stem = db::slugify(original.rsplit_once('.').map(|(a, _)| a).unwrap_or("file"));
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    // Random suffix: same-millisecond same-name uploads cannot overwrite each other.
    let filename = format!("{stamp}-{}-{stem}.{ext}", &auth::random_token()[..8]);
    std::fs::create_dir_all(&state.uploads).ok();
    if std::fs::write(state.uploads.join(&filename), &data).is_err() {
        return forbidden("Could not store the file.");
    }
    // Thumbnail (chunk 11): decode raster images, cap dimensions to stop
    // decompression bombs, write a max-400px JPEG thumb next to original.
    let (mut width, mut height, mut thumb_name) = (0i64, 0i64, String::new());
    if matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "gif" | "webp") {
        if let Ok(img) = image::load_from_memory(&data) {
            let (w, h) = (img.width(), img.height());
            if w <= 12000 && h <= 12000 && (w as u64) * (h as u64) <= 60_000_000 {
                width = w as i64; height = h as i64;
                let thumb = img.thumbnail(400, 400);
                let name = format!("thumb-{filename}.jpg");
                let mut buf = std::io::Cursor::new(Vec::new());
                if thumb.write_to(&mut buf, image::ImageFormat::Jpeg).is_ok()
                    && std::fs::write(state.uploads.join(&name), buf.into_inner()).is_ok() {
                    thumb_name = name;
                }
            }
        }
    }
    let c = state.db();
    if c.execute("INSERT INTO media(filename,original_name,mime,size,uploaded_by,width,height,thumb_filename) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
              rusqlite::params![filename, original, mime, data.len() as i64, s.user.id,
                                width, height, thumb_name]).is_err() {
        std::fs::remove_file(state.uploads.join(&filename)).ok();
        if !thumb_name.is_empty() { std::fs::remove_file(state.uploads.join(&thumb_name)).ok(); }
        return forbidden("Could not store the file.");
    }
    redirect("/admin/media")
}

pub async fn delete_media(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let filename: Option<String> = {
        let c = state.db();
        let row: Option<(String, Option<i64>, String)> = c.query_row(
            "SELECT filename,uploaded_by,thumb_filename FROM media WHERE id=?1", [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok();
        match row {
            Some((name, owner, thumb)) if s.user.can_edit_post(owner) => {
                c.execute("DELETE FROM media WHERE id=?1", [id]).ok();
                Some(if thumb.is_empty() { name } else { format!("{name}\n{thumb}") })
            }
            Some(_) => return (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response(),
            None => None,
        }
    };
    if let Some(name) = filename {
        // Defence in depth: never let a stored name escape the uploads dir.
        for name in name.split('\n') {
            if !name.contains('/') && !name.contains('\\') && !name.contains("..") {
                std::fs::remove_file(state.uploads.join(name)).ok();
            }
        }
    }
    redirect("/admin/media")
}

// ---------- users (admin only) ----------
pub async fn users_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if !s.user.is_admin() { return forbidden("Only admins manage users."); }
    let rows: String = {
        let c = state.db();
        let mut st = c.prepare("SELECT id,username,email,role FROM users ORDER BY id").unwrap();
        let items: Vec<(i64, String, String, String)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap().filter_map(|x| x.ok()).collect();
        items.iter().map(|(id, u, e, role)| {
            let sel = |r: &str| if role == r { " selected" } else { "" };
            let del = if *id == s.user.id { String::new() } else { format!(
                r#"<form method="post" action="/admin/users/{id}/delete" data-confirm="Delete this user? Their posts stay, author becomes none.">
                   <input type="hidden" name="csrf" value="{}">
                   <button class="btn danger" type="submit">Delete</button></form>"#, s.csrf) };
            format!(
            r#"<tr><td>{id}</td><td><strong>{}</strong></td><td colspan="2">
               <form method="post" action="/admin/users/{id}/edit" class="editor-bar">
                 <input type="hidden" name="csrf" value="{}">
                 <input name="email" type="email" value="{}" aria-label="Email" style="max-width:220px;margin:0">
                 <select name="role" aria-label="Role">
                   <option value="author"{}>Author</option>
                   <option value="editor"{}>Editor</option>
                   <option value="admin"{}>Admin</option></select>
                 <input name="password" type="password" placeholder="New password (blank = keep)" minlength="8" style="max-width:220px;margin:0">
                 <button class="btn ghost" type="submit">Save</button></form>{del}</td></tr>"#,
            esc(u), s.csrf, esc(e), sel("author"), sel("editor"), sel("admin"))
        }).collect()
    };
    layout("Users", Some(&s.user), &s.csrf, &format!(
        r#"<h1>Users</h1><div class="card"><h2>Add user</h2>
           <form method="post" action="/admin/users">
             <input type="hidden" name="csrf" value="{}">
             <label>Username</label><input name="username" required>
             <label>Email</label><input name="email" type="email">
             <label>Password</label><input name="password" type="password" required minlength="8">
             <label>Role</label><select name="role">
               <option value="author">Author</option><option value="editor">Editor</option>
               <option value="admin">Admin</option></select>
             <button class="btn" type="submit">Create user</button></form></div>
           <div class="card"><table><tr><th>ID</th><th>Username</th><th>Email · Role · Reset password</th></tr>{rows}</table></div>"#,
        s.csrf)).into_response()
}

#[derive(Deserialize)]
pub struct UserForm { #[serde(default)] csrf: String, username: String, email: String, password: String, role: String }

pub async fn create_user(State(state): State<AppState>, headers: HeaderMap, Form(f): Form<UserForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if !s.user.is_admin() { return forbidden("Only admins manage users."); }
    let role = match f.role.as_str() { "admin" => "admin", "editor" => "editor", _ => "author" };
    let username = f.username.trim().to_ascii_lowercase();
    if username.len() < 3 || username.len() > 64
        || !username.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
        return forbidden("Username must be 3-64 characters: letters, numbers, _ - .");
    }
    let email = f.email.trim();
    if !email.is_empty() && (email.len() > 254 || !email.contains('@') || email.contains(char::is_whitespace)) {
        return forbidden("That email address does not look valid.");
    }
    if f.password.chars().count() < 8 || f.password.len() > 256 {
        return forbidden("Password must be at least 8 characters.");
    }
    let hash = match auth::hash_password(&f.password) { Ok(h) => h, Err(_) => return forbidden("Hashing failed.") };
    let c = state.db();
    match c.execute("INSERT INTO users(username,email,password_hash,role) VALUES(?1,?2,?3,?4)",
                    rusqlite::params![username, email, hash, role]) {
        Ok(_) => redirect("/admin/users"),
        Err(_) => forbidden("Could not create user — username may already exist."),
    }
}

#[derive(Deserialize)]
pub struct UserEditForm { #[serde(default)] csrf: String, email: String,
    role: String, #[serde(default)] password: String }

pub async fn edit_user(State(state): State<AppState>, headers: HeaderMap,
                       Path(id): Path<i64>, Form(f): Form<UserEditForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if !s.user.is_admin() { return forbidden("Only admins manage users."); }
    let role = match f.role.as_str() { "admin" => "admin", "editor" => "editor", _ => "author" };
    let email = f.email.trim();
    if !email.is_empty() && (email.len() > 254 || !email.contains('@') || email.contains(char::is_whitespace)) {
        return forbidden("That email address does not look valid.");
    }
    let c = state.db();
    let exists: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE id=?1)",
        [id], |r| r.get(0)).unwrap_or(false);
    if !exists { return forbidden("That user does not exist."); }
    // Never demote the last admin (lockout protection).
    if role != "admin" {
        let admins: i64 = c.query_row(
            "SELECT COUNT(*) FROM users WHERE role='admin' AND id<>?1", [id],
            |r| r.get(0)).unwrap_or(0);
        let was_admin: bool = c.query_row(
            "SELECT role='admin' FROM users WHERE id=?1", [id], |r| r.get(0)).unwrap_or(false);
        if was_admin && admins == 0 {
            return forbidden("This is the last admin — promote someone else first.");
        }
    }
    if f.password.is_empty() {
        c.execute("UPDATE users SET email=?1,role=?2 WHERE id=?3",
                  rusqlite::params![email, role, id]).ok();
    } else {
        if f.password.chars().count() < 8 || f.password.len() > 256 {
            return forbidden("Password must be at least 8 characters.");
        }
        let hash = match auth::hash_password(&f.password) {
            Ok(h) => h, Err(_) => return forbidden("Hashing failed.") };
        c.execute("UPDATE users SET email=?1,role=?2,password_hash=?3 WHERE id=?4",
                  rusqlite::params![email, role, hash, id]).ok();
        // Password reset by admin revokes that user's sessions.
        c.execute("DELETE FROM sessions WHERE user_id=?1", [id]).ok();
    }
    redirect("/admin/users")
}

pub async fn delete_user(State(state): State<AppState>, headers: HeaderMap,
                         Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if !s.user.is_admin() { return forbidden("Only admins manage users."); }
    if id == s.user.id { return forbidden("You cannot delete your own account."); }
    let c = state.db();
    let admins: i64 = c.query_row(
        "SELECT COUNT(*) FROM users WHERE role='admin' AND id<>?1", [id],
        |r| r.get(0)).unwrap_or(0);
    let was_admin: bool = c.query_row(
        "SELECT role='admin' FROM users WHERE id=?1", [id], |r| r.get(0)).unwrap_or(false);
    if was_admin && admins == 0 {
        return forbidden("This is the last admin — promote someone else first.");
    }
    c.execute("DELETE FROM users WHERE id=?1", [id]).ok();
    redirect("/admin/users")
}

// ---------- settings (admin only) ----------
pub async fn settings_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if !s.user.is_admin() { return forbidden("Only admins change settings."); }
    let (title, site_url, admin_email, languages, default_lang, pending_mail,
         smtp, smtp_source, smtp_pass_set) = {
        let c = state.db();
        let get = |k: &str| db::get_setting(&c, k).unwrap_or_default();
        (db::site_title(&c), db::site_url(&c), get("admin_email"),
         db::get_setting(&c, "site_languages").unwrap_or_else(|| "en".into()),
         db::get_setting(&c, "default_language").unwrap_or_else(|| "en".into()),
         c.query_row("SELECT COUNT(*) FROM plugin_outbox WHERE status='queued'",
                     [], |r| r.get::<_, i64>(0)).unwrap_or(0),
         (get("smtp_host"), get("smtp_port"), get("smtp_user"),
          get("smtp_from"), get("smtp_tls")),
         mail::smtp_source(&c),
         !get("smtp_pass").is_empty())
    };
    let mail_note = match smtp_source {
        "environment" => format!("<p class=\"muted\">Email is set up via server environment variables (they override the form below). {pending_mail} message(s) queued.</p>"),
        "settings" => format!("<p class=\"muted\">Email is set up. {pending_mail} message(s) queued.</p>"),
        _ => format!("<p class=\"muted\">Email is not set up yet — password reset and form notifications won't send. Fill the SMTP form below. {pending_mail} message(s) waiting.</p>"),
    };
    let url_warn = if site_url.is_empty() {
        r#"<p class="warn">Site URL is blank: sitemap and SEO links will be relative, which search engines dislike. Set it below.</p>"#
    } else { "" };
    let tls_sel = |v: &str| if smtp.4 == v { " selected" } else { "" };
    layout("Settings", Some(&s.user), &s.csrf, &format!(
        r#"<h1>Settings</h1>{url_warn}<div class="card">
           <form method="post" action="/admin/settings">
             <input type="hidden" name="csrf" value="{}">
             <label>Site title</label><input name="site_title" required value="{}">
             <label>Site URL <span class="muted">(for canonical links + sitemap, e.g. https://example.com — blank = relative)</span></label>
             <input name="site_url" value="{}" placeholder="https://example.com">
             <label>Admin email <span class="muted">(form notifications go here)</span></label>
             <input name="admin_email" type="email" value="{}">
             <label>Site languages <span class="muted">(comma separated, e.g. en,fi,sv)</span></label>
             <input name="site_languages" value="{}">
             <label>Default language</label>
             <input name="default_language" maxlength="8" value="{}">
             <button class="btn" type="submit">Save settings</button></form>{mail_note}
             <form method="post" action="/admin/settings/drain-mail">
               <input type="hidden" name="csrf" value="{}">
               <button class="btn ghost" type="submit">Send queued mail now</button></form></div>
           <div class="card"><h2>Email (SMTP)</h2>
             <p class="muted">Used for password reset, form notifications and plugin mail.
               Server environment variables (RUSTYWP_SMTP_*) override these values.</p>
             <form method="post" action="/admin/settings/smtp">
               <input type="hidden" name="csrf" value="{}">
               <label>SMTP host</label><input name="smtp_host" value="{}" placeholder="smtp.example.com">
               <label>Port</label><input name="smtp_port" type="number" min="1" max="65535" value="{}" placeholder="587">
               <label>Username</label><input name="smtp_user" value="{}" autocomplete="off">
               <label>Password <span class="muted">({})</span></label>
               <input name="smtp_pass" type="password" value="" autocomplete="new-password"
                      placeholder="{}">
               <label>From address</label><input name="smtp_from" type="email" value="{}" placeholder="site@example.com">
               <label>Encryption</label><select name="smtp_tls">
                 <option value="starttls"{}>STARTTLS (usually port 587)</option>
                 <option value="implicit"{}>SSL/TLS (usually port 465)</option>
                 <option value="off"{}>None (local testing only)</option></select>
               <button class="btn" type="submit">Save email settings</button></form>
             <form method="post" action="/admin/settings/smtp/test">
               <input type="hidden" name="csrf" value="{}">
               <label>Send a test email to</label>
               <input name="test_to" type="email" value="{}">
               <button class="btn ghost" type="submit">Send test</button></form></div>"#,
        s.csrf, esc(&title), esc(&site_url), esc(&admin_email),
        esc(&languages), esc(&default_lang), s.csrf, s.csrf,
        esc(&smtp.0), esc(&smtp.1), esc(&smtp.2),
        if smtp_pass_set { "saved — leave blank to keep it" } else { "not saved yet" },
        if smtp_pass_set { "••••••••" } else { "" },
        esc(&smtp.3), tls_sel("starttls"), tls_sel("implicit"), tls_sel("off"),
        s.csrf, esc(&admin_email))).into_response()
}

#[derive(Deserialize)]
pub struct SettingsForm { #[serde(default)] csrf: String, site_title: String,
    #[serde(default)] site_url: Option<String>,
    #[serde(default)] admin_email: Option<String>,
    #[serde(default)] site_languages: Option<String>,
    #[serde(default)] default_language: Option<String> }

pub async fn save_settings(State(state): State<AppState>, headers: HeaderMap, Form(f): Form<SettingsForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if !s.user.is_admin() { return forbidden("Only admins change settings."); }
    let title = f.site_title.trim();
    if title.is_empty() || title.chars().count() > 200 {
        return forbidden("Site title is required (max 200 characters).");
    }
    let site_url = f.site_url.as_deref().map(|v| v.trim().trim_end_matches('/').to_string());
    if let Some(url) = &site_url {
        if !db::valid_site_url(url) {
            return forbidden("Site URL must look like https://example.com (or be blank).");
        }
    }
    if let Some(email) = &f.admin_email {
        let email = email.trim();
        if !email.is_empty() && !mail::valid_email(email) {
            return forbidden("Admin email does not look valid.");
        }
    }
    let langs: Option<Vec<String>> = f.site_languages.as_ref().map(|raw|
        raw.split(',').map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).collect());
    if let Some(langs) = &langs {
        if langs.is_empty() || langs.len() > 20 || !langs.iter().all(|l| db::valid_lang(l)) {
            return forbidden("Languages must look like en,fi,sv (max 20).");
        }
    }
    if let Some(d) = &f.default_language {
        if !db::valid_lang(d.trim()) { return forbidden("Default language must look like en."); }
    }
    let c = state.db();
    db::set_setting(&c, "site_title", title);
    if let Some(url) = &site_url { db::set_setting(&c, "site_url", url); }
    if let Some(email) = &f.admin_email { db::set_setting(&c, "admin_email", email.trim()); }
    if let Some(langs) = &langs { db::set_setting(&c, "site_languages", &langs.join(",")); }
    if let Some(d) = &f.default_language { db::set_setting(&c, "default_language", d.trim()); }
    redirect("/admin/settings")
}

#[derive(Deserialize)]
pub struct SmtpForm {
    #[serde(default)] csrf: String,
    #[serde(default)] smtp_host: String, #[serde(default)] smtp_port: String,
    #[serde(default)] smtp_user: String, #[serde(default)] smtp_pass: String,
    #[serde(default)] smtp_from: String, #[serde(default)] smtp_tls: String,
}
pub async fn save_smtp(State(state): State<AppState>, headers: HeaderMap,
                       Form(f): Form<SmtpForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if !s.user.is_admin() { return forbidden("Only admins change settings."); }
    let host = f.smtp_host.trim();
    if !host.is_empty() && (host.len() > 253 || host.contains(char::is_whitespace)
        || host.contains("://")) {
        return forbidden("SMTP host should look like smtp.example.com.");
    }
    let port = f.smtp_port.trim();
    if !port.is_empty() && port.parse::<u16>().map(|p| p == 0).unwrap_or(true) {
        return forbidden("SMTP port must be a number like 587 or 465.");
    }
    let from = f.smtp_from.trim();
    if !from.is_empty() && !mail::valid_email(from) {
        return forbidden("From address does not look like an email address.");
    }
    if !["starttls", "implicit", "off", ""].contains(&f.smtp_tls.trim()) {
        return forbidden("Encryption must be STARTTLS, SSL/TLS or None.");
    }
    let c = state.db();
    db::set_setting(&c, "smtp_host", host);
    db::set_setting(&c, "smtp_port", port);
    db::set_setting(&c, "smtp_user", f.smtp_user.trim());
    // Blank password = keep the saved one; it is never echoed back.
    if !f.smtp_pass.is_empty() {
        db::set_setting(&c, "smtp_pass", &f.smtp_pass);
    }
    db::set_setting(&c, "smtp_from", from);
    db::set_setting(&c, "smtp_tls", f.smtp_tls.trim());
    redirect("/admin/settings")
}

#[derive(Deserialize)]
pub struct SmtpTestForm { #[serde(default)] csrf: String, #[serde(default)] test_to: String }
pub async fn test_smtp(State(state): State<AppState>, headers: HeaderMap,
                       Form(f): Form<SmtpTestForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if !s.user.is_admin() { return forbidden("Only admins change settings."); }
    let to = f.test_to.trim();
    if !mail::valid_email(to) {
        return forbidden("Enter a valid email address for the test.");
    }
    let cfg = { let c = state.db(); mail::smtp_config(&c) };
    let Some(cfg) = cfg else {
        return forbidden("Email is not set up yet — save the SMTP settings first, then send a test.");
    };
    match mail::send(&cfg, to, "RustyWP test email 🦀",
                     "Hello! Your RustyWP email settings work. Rusty carried this home.") {
        Ok(()) => layout("Settings", Some(&s.user), &s.csrf, &format!(
            r#"<div class="card"><h1>Test email sent</h1>
               <p>Sent to {}. Check the inbox (and spam folder, just in case).</p>
               <p><a class="btn" href="/admin/settings">← Back to settings</a></p></div>"#,
            esc(to))).into_response(),
        Err(e) => forbidden(&format!(
            "The test email could not be sent. Check host, port, username and password, then try again. ({e})")),
    }
}

// ---------- revisions ----------
pub async fn restore_revision(
    State(state): State<AppState>, headers: HeaderMap,
    Path((id, rev_id)): Path<(i64, i64)>, Form(f): Form<CsrfForm>,
) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let c = state.db();
    let existing = match db::get_post(&c, id) {
        Some(p) if s.user.can_edit_post(p.author_id) => p,
        _ => return (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response(),
    };
    // Revision must belong to this post (no cross-post restore).
    let rev = db::list_revisions(&c, id).into_iter().find(|r| r.id == rev_id);
    let Some(rev) = rev else {
        return (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response();
    };
    // Current version becomes a revision first, so restore is undoable.
    db::save_revision(&c, &existing);
    let slug = db::unique_slug(&c, &rev.slug, id);
    let status = clean_status(&rev.status);
    if c.execute(
        "UPDATE posts SET slug=?1,title=?2,content=?3,status=?4,publish_at=?5,blocks_json='',updated_at=datetime('now') WHERE id=?6",
        rusqlite::params![slug, rev.title, db::sanitize_html(&rev.content), status, rev.publish_at, id],
    ).is_err() {
        return forbidden("Could not restore the revision.");
    }
    redirect(&format!("/admin/posts/{id}/edit"))
}

// ---------- menus (editor+) ----------
fn require_menu_manager(state: &AppState, headers: &HeaderMap) -> Result<auth::Session, Response> {
    let s = require(state, headers)?;
    if s.user.can_manage_terms() { Ok(s) }
    else { Err(forbidden("Only editors and admins manage menus.")) }
}

/// Custom menu URLs: relative paths, fragments, http(s)/mailto/tel only.
/// Rejects javascript:/data:/protocol-relative/control-char tricks.
pub fn valid_menu_url(url: &str) -> bool {
    let url = url.trim();
    if url.is_empty() || url.chars().count() > 500
        || url.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\\') {
        return false;
    }
    if url.starts_with("//") { return false; }
    if url.starts_with('/') || url.starts_with('#') { return true; }
    ["https://", "http://", "mailto:", "tel:"].iter().any(|p| url.starts_with(p))
}

pub async fn menus_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require_menu_manager(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let (menus, items, posts, cats, tags) = {
        let c = state.db();
        let mut st = c.prepare("SELECT id,name,is_primary FROM menus ORDER BY id").unwrap();
        let menus: Vec<(i64, String, i64)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap().filter_map(|x| x.ok()).collect();
        let mut st = c.prepare(
            "SELECT mi.id,mi.menu_id,mi.label,mi.url,mi.post_id,mi.position,p.title,p.status,mi.parent_id
             FROM menu_items mi LEFT JOIN posts p ON p.id=mi.post_id
             ORDER BY mi.menu_id,mi.position,mi.id").unwrap();
        type MenuItemRow = (i64, i64, String, String, Option<i64>, i64, Option<String>, Option<String>, i64);
        let items: Vec<MenuItemRow> =
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?,
                                     r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?)))
              .unwrap().filter_map(|x| x.ok()).collect();
        let posts = db::list_posts(&c, false);
        let cats = db::list_terms(&c, "category");
        let tags = db::list_terms(&c, "tag");
        (menus, items, posts, cats, tags)
    };
    let term_options: String =
        cats.iter().map(|(slug,name,n)| format!(r#"<option value="/category/{slug}">Category: {} ({n})</option>"#, esc(name))).collect::<String>()
        + &tags.iter().map(|(slug,name,n)| format!(r#"<option value="/tag/{slug}">Tag: {} ({n})</option>"#, esc(name))).collect::<String>();
    let post_options: String = posts.iter().map(|p| format!(
        r#"<option value="{}">{} ({}, {})</option>"#,
        p.id, esc(&p.title), esc(&p.kind), esc(&p.status))).collect();
    let mut body = format!(r#"<h1>Menus</h1>
        <div class="card"><h2>New menu</h2>
          <form method="post" action="/admin/menus">
            <input type="hidden" name="csrf" value="{}">
            <label>Name</label><input name="name" required placeholder="Main menu">
            <label><input type="checkbox" name="is_primary" value="1" style="width:auto"> Primary (shown in site header)</label>
            <p><button class="btn" type="submit">Create menu</button></p></form></div>"#, s.csrf);
    for (menu_id, name, primary) in &menus {
        let menu_items: Vec<_> = items.iter().filter(|i| i.1 == *menu_id).collect();
        let known: std::collections::HashSet<String> = posts.iter()
            .map(|p| format!("/{}", p.slug))
            .chain(cats.iter().map(|(slug,_,_)| format!("/category/{slug}")))
            .chain(tags.iter().map(|(slug,_,_)| format!("/tag/{slug}")))
            .chain(["/".into(), "/search".into(), "/feed".into()])
            .collect();
        let parent_options: String = menu_items.iter().filter(|i| i.8 == 0)
            .map(|i| format!(r#"<option value="{}">{}</option>"#, i.0, esc(&i.2))).collect();
        let rows: String = menu_items.iter().map(|i| {
            let target = match i.4 {
                Some(_) => format!("→ {} <span class=\"muted\">({})</span>",
                    esc(i.6.as_deref().unwrap_or("(deleted)")),
                    esc(i.7.as_deref().unwrap_or(""))),
                None => format!("→ {}", esc(&i.3)),
            };
            let dup = menu_items.iter().filter(|j| j.0 != i.0
                && j.2.eq_ignore_ascii_case(&i.2) && j.3 == i.3 && j.4 == i.4).count() > 0;
            let broken = i.4.is_none() && i.3.starts_with('/')
                && !known.contains(i.3.split(['?', '#']).next().unwrap_or(""));
            let warn = format!("{}{}",
                if dup { r#" <span class="badge pending">duplicate?</span>"# } else { "" },
                if broken { r#" <span class="badge spam">broken link?</span>"# } else { "" });
            let indent = if i.8 != 0 { "— " } else { "" };
            format!(r#"<tr class="menu-row" draggable="true" data-item-id="{}" data-menu-id="{menu_id}">
                <td title="Drag to reorder">{} {}</td>
                <td><strong>{indent}{}</strong>{warn}
                  <details><summary>Edit</summary>
                  <form method="post" action="/admin/menus/{menu_id}/items/{}/edit">
                    <input type="hidden" name="csrf" value="{}">
                    <label>Label</label><input name="label" value="{}">
                    <label>URL <span class="muted">(blank keeps post link)</span></label>
                    <input name="url" value="{}">
                    <label>Parent item</label>
                    <select name="parent_id"><option value="">— top level —</option>{}</select>
                    <button class="btn ghost" type="submit">Save item</button></form></details></td>
                <td>{target}</td>
                <td><form method="post" action="/admin/menus/{menu_id}/items/{}/delete" data-confirm="Are you sure?">
                  <input type="hidden" name="csrf" value="{}">
                  <button class="btn danger" type="submit">Delete</button></form></td></tr>"#,
                i.0, icons::icon("grip-vertical"), i.5, esc(&i.2), i.0, s.csrf, esc(&i.2), esc(&i.3),
                menu_items.iter().filter(|j| j.8 == 0 && j.0 != i.0)
                    .map(|j| format!(r#"<option value="{}"{}>{}</option>"#, j.0,
                        if i.8 == j.0 { " selected" } else { "" }, esc(&j.2)))
                    .collect::<String>(),
                i.0, s.csrf)
        }).collect();
        body += &format!(r#"<div class="card"><h2>{} {}</h2>
            <table><tr><th>Order</th><th>Label</th><th>Target</th><th></th></tr>{rows}</table>
            <h3>Add item</h3>
            <form method="post" action="/admin/menus/{menu_id}/items">
              <input type="hidden" name="csrf" value="{csrf}">
              <label>Label <span class="muted">(blank = post title)</span></label><input name="label">
              <label>Link to post/page/entry</label>
              <select name="post_id"><option value="">— custom URL below —</option>{post_options}</select>
              <label>Or link to a category / tag archive</label>
              <select name="term_url"><option value="">— none —</option>{term_options}</select>
              <label>Custom URL <span class="muted">(/path, https://…, mailto:…)</span></label>
              <input name="url" placeholder="/about">
              <label>Parent item <span class="muted">(nesting, one level)</span></label>
              <select name="parent_id"><option value="">— top level —</option>{parent_options}</select>
              <label>Order</label><input name="position" type="number" value="0">
              <p class="muted">Tip: drag rows to reorder.</p>
              <button class="btn" type="submit">Add item</button></form>
            <form method="post" action="/admin/menus/{menu_id}/delete" data-confirm="Delete this menu and its items?">
              <input type="hidden" name="csrf" value="{csrf}">
              <button class="btn danger" type="submit">Delete menu</button></form></div>"#,
            esc(name),
            if *primary == 1 { r#"<span class="badge approved">primary</span>"# } else { "" },
            csrf = s.csrf);
    }
    if menus.is_empty() {
        body += r#"<p class="muted">No menus yet. Create one and mark it primary to show it in the header.</p>"#;
    }
    layout("Menus", Some(&s.user), &s.csrf, &body).into_response()
}

#[derive(Deserialize)]
pub struct MenuForm {
    #[serde(default)] csrf: String, name: String,
    #[serde(default)] is_primary: Option<String>,
}

pub async fn create_menu(State(state): State<AppState>, headers: HeaderMap, Form(f): Form<MenuForm>) -> Response {
    let s = match require_menu_manager(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let name = f.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return forbidden("Menu name is required (max 100 characters).");
    }
    let c = state.db();
    let primary = f.is_primary.is_some();
    if primary { c.execute("UPDATE menus SET is_primary=0", []).ok(); }
    if c.execute("INSERT INTO menus(name,is_primary) VALUES(?1,?2)",
                 rusqlite::params![name, primary as i64]).is_err() {
        return forbidden("Could not create the menu.");
    }
    redirect("/admin/menus")
}

pub async fn delete_menu(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response {
    let s = match require_menu_manager(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    { let c = state.db();
      c.execute("DELETE FROM menus WHERE id=?1", [id]).ok(); }
    redirect("/admin/menus")
}

#[derive(Deserialize)]
pub struct MenuItemForm {
    #[serde(default)] csrf: String, label: String, url: String,
    #[serde(default)] post_id: String, #[serde(default)] position: String,
    #[serde(default)] term_url: String,
    #[serde(default)] parent_id: String,
}

pub async fn create_menu_item(State(state): State<AppState>, headers: HeaderMap, Path(menu_id): Path<i64>, Form(f): Form<MenuItemForm>) -> Response {
    let s = match require_menu_manager(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let label = f.label.trim();
    if label.chars().count() > 100 {
        return forbidden("Menu label is too long (max 100 characters).");
    }
    let position: i64 = f.position.trim().parse().unwrap_or(0).clamp(-1000, 1000);
    let parent_id: i64 = f.parent_id.trim().parse().unwrap_or(0);
    let c = state.db();
    if !c.query_row("SELECT EXISTS(SELECT 1 FROM menus WHERE id=?1)", [menu_id],
                    |r| r.get::<_, bool>(0)).unwrap_or(false) {
        return (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response();
    }
    let post_id: Option<i64> = if f.post_id.trim().is_empty() { None }
        else { match f.post_id.trim().parse::<i64>() { Ok(v) => Some(v), Err(_) => return forbidden("Invalid post selection.") } };
    let term_url = f.term_url.trim();
    let url_owned;
    let url = if !term_url.is_empty() {
        // Only real category/tag archives from the picker.
        let valid = ["/category/", "/tag/"].iter().any(|pre| term_url.starts_with(pre))
            && term_url.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c,'/'|'-'));
        if !valid { return forbidden("Invalid category/tag selection."); }
        let (tax, slug) = if let Some(x) = term_url.strip_prefix("/category/") {
            ("category", x) } else { ("tag", term_url.strip_prefix("/tag/").unwrap()) };
        if db::term_archive(&c, tax, slug).is_none() {
            return forbidden("That category/tag does not exist.");
        }
        url_owned = term_url.to_string(); &url_owned
    } else { f.url.trim() };
    match post_id {
        Some(pid) => {
            if db::get_post(&c, pid).is_none() {
                return forbidden("That post does not exist.");
            }
            c.execute("INSERT INTO menu_items(menu_id,label,url,post_id,position,parent_id,sort_order) VALUES(?1,?2,'',?3,?4,?5,?4)",
                      rusqlite::params![menu_id, label, pid, position, parent_id]).ok();
        }
        None => {
            if label.is_empty() && term_url.is_empty() { return forbidden("Custom-URL items need a label."); }
            let label = if label.is_empty() {
                url.rsplit('/').next().unwrap_or("").replace('-', " ")
            } else { label.to_string() };
            let label = &label;
            if !valid_menu_url(url) {
                return forbidden("URL must be a /path, https://…, http://…, mailto:… or tel:… link.");
            }
            c.execute("INSERT INTO menu_items(menu_id,label,url,post_id,position,parent_id,sort_order) VALUES(?1,?2,?3,NULL,?4,?5,?4)",
                      rusqlite::params![menu_id, label, url, position, parent_id]).ok();
        }
    }
    redirect("/admin/menus")
}

pub async fn delete_menu_item(State(state): State<AppState>, headers: HeaderMap, Path((menu_id, item_id)): Path<(i64, i64)>, Form(f): Form<CsrfForm>) -> Response {
    let s = match require_menu_manager(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    { let c = state.db();
      c.execute("DELETE FROM menu_items WHERE id=?1 AND menu_id=?2",
                rusqlite::params![item_id, menu_id]).ok(); }
    redirect("/admin/menus")
}

#[derive(Deserialize)]
pub struct MenuItemEditForm {
    #[serde(default)] csrf: String, label: String,
    #[serde(default)] url: String, #[serde(default)] parent_id: String,
}
pub async fn edit_menu_item(State(state): State<AppState>, headers: HeaderMap,
    Path((menu_id, item_id)): Path<(i64, i64)>, Form(f): Form<MenuItemEditForm>) -> Response {
    let s = match require_menu_manager(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let label = f.label.trim();
    if label.chars().count() > 100 {
        return forbidden("Menu label is too long (max 100 characters).");
    }
    let url = f.url.trim();
    if !url.is_empty() && !valid_menu_url(url) {
        return forbidden("URL must be a /path, https://…, http://…, mailto:… or tel:… link.");
    }
    let parent_id: i64 = f.parent_id.trim().parse().unwrap_or(0);
    let parent_id = if parent_id == item_id { 0 } else { parent_id };
    let c = state.db();
    // Parent must be a top-level item of the same menu (one nesting level).
    if parent_id != 0 { let pid = parent_id;
        let ok: bool = c.query_row(
            "SELECT EXISTS(SELECT 1 FROM menu_items WHERE id=?1 AND menu_id=?2 AND parent_id=0)",
            rusqlite::params![pid, menu_id], |r| r.get(0)).unwrap_or(false);
        if !ok { return forbidden("Parent must be a top-level item in this menu."); }
    }
    if url.is_empty() {
        c.execute("UPDATE menu_items SET label=?1,parent_id=?2 WHERE id=?3 AND menu_id=?4",
                  rusqlite::params![label, parent_id, item_id, menu_id]).ok();
    } else {
        c.execute("UPDATE menu_items SET label=?1,url=?2,post_id=NULL,parent_id=?3 WHERE id=?4 AND menu_id=?5",
                  rusqlite::params![label, url, parent_id, item_id, menu_id]).ok();
    }
    redirect("/admin/menus")
}

#[derive(Deserialize)]
pub struct MenuReorderForm {
    #[serde(default)] csrf: String, #[serde(default)] ids: String,
}
pub async fn reorder_menu_items(State(state): State<AppState>, headers: HeaderMap,
    Path(menu_id): Path<i64>, Form(f): Form<MenuReorderForm>) -> Response {
    let s = match require_menu_manager(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let c = state.db();
    for (pos, id) in f.ids.split(',').filter_map(|x| x.trim().parse::<i64>().ok())
        .take(200).enumerate() {
        c.execute("UPDATE menu_items SET position=?1,sort_order=?1 WHERE id=?2 AND menu_id=?3",
                  rusqlite::params![pos as i64, id, menu_id]).ok();
    }
    redirect("/admin/menus")
}

// ---------- comments moderation ----------
// Editors/admins moderate everything; authors only comments on their own posts.
fn comment_visible_to(c: &rusqlite::Connection, user: &User, comment_id: i64) -> Option<db::Comment> {
    let cm = c.query_row(
        "SELECT cm.id,p.title,p.slug,cm.author_name,cm.author_email,
                cm.body,cm.status,cm.created_at,p.author_id
         FROM comments cm JOIN posts p ON p.id=cm.post_id WHERE cm.id=?1",
        [comment_id],
        |r| Ok((db::Comment {
            id: r.get(0)?, post_title: r.get(1)?, post_slug: r.get(2)?,
            author_name: r.get(3)?, author_email: r.get(4)?, body: r.get(5)?,
            status: r.get(6)?, created_at: r.get(7)?,
        }, r.get::<_, Option<i64>>(8)?))).ok()?;
    if user.can_edit_post(cm.1) { Some(cm.0) } else { None }
}

#[derive(Deserialize)]
pub struct StatusQuery { status: Option<String> }

pub async fn comments_page(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<StatusQuery>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let filter = match q.status.as_deref() {
        Some("approved") => "approved", Some("spam") => "spam",
        Some("all") => "all", _ => "pending",
    };
    let comments: Vec<db::Comment> = {
        let c = state.db();
        let mut st = c.prepare(
            "SELECT cm.id,p.title,p.slug,cm.author_name,cm.author_email,
                    cm.body,cm.status,cm.created_at
             FROM comments cm JOIN posts p ON p.id=cm.post_id
             WHERE (?1='all' OR cm.status=?1)
               AND (?2=1 OR p.author_id=?3)
             ORDER BY cm.id DESC LIMIT 200").unwrap();
        st.query_map(rusqlite::params![filter, s.user.can_manage_terms() as i64, s.user.id],
            |r| Ok(db::Comment {
                id: r.get(0)?, post_title: r.get(1)?, post_slug: r.get(2)?,
                author_name: r.get(3)?, author_email: r.get(4)?, body: r.get(5)?,
                status: r.get(6)?, created_at: r.get(7)?,
            })).unwrap().filter_map(|x| x.ok()).collect()
    };
    let rows: String = comments.iter().map(|cm| {
        let action = |verb: &str, label: &str| format!(
            r#"<form method="post" action="/admin/comments/{}/{verb}">
                 <input type="hidden" name="csrf" value="{}">
                 <button class="btn ghost" type="submit">{label}</button></form>"#, cm.id, s.csrf);
        format!(r#"<tr><td><strong>{}</strong><br><span class="muted">{}</span><br>
            <span class="muted">{}</span></td>
            <td>{}</td>
            <td><a href="/{}">{}</a><br><span class="badge {}">{}</span></td>
            <td class="actions">{}{}{}</td></tr>"#,
            esc(&cm.author_name), esc(&cm.author_email), esc(&cm.created_at),
            esc(&cm.body).replace('\n', "<br>"),
            esc(&cm.post_slug), esc(&cm.post_title), esc(&cm.status), esc(&cm.status),
            if cm.status != "approved" { action("approve", "Approve") } else { String::new() },
            if cm.status != "spam" { action("spam", "Spam") } else { String::new() },
            action("delete", "Delete"))
    }).collect();
    let tabs: String = ["pending", "approved", "spam", "all"].iter().map(|t| format!(
        r#"<a class="btn {}" href="/admin/comments?status={t}">{}</a> "#,
        if *t == filter { "" } else { "ghost" }, capitalize(t))).collect();
    layout("Comments", Some(&s.user), &s.csrf, &format!(
        r#"<h1>Comments</h1><p>{tabs}</p>
           <div class="card"><table><tr><th>Author</th><th>Comment</th><th>On</th><th>Actions</th></tr>
           {rows}</table>{}</div>"#,
        if comments.is_empty() { "<p class=\"muted\">No comments here. Rusty is at peace.</p>" } else { "" }
    )).into_response()
}

fn moderate(state: &AppState, headers: &HeaderMap, id: i64, f: &CsrfForm, verb: &str) -> Response {
    let s = match require(state, headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let c = state.db();
    if comment_visible_to(&c, &s.user, id).is_none() {
        return (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response();
    }
    match verb {
        "approve" => { c.execute("UPDATE comments SET status='approved' WHERE id=?1", [id]).ok(); }
        "spam" => { c.execute("UPDATE comments SET status='spam' WHERE id=?1", [id]).ok(); }
        _ => { c.execute("DELETE FROM comments WHERE id=?1", [id]).ok(); }
    }
    redirect("/admin/comments")
}

pub async fn approve_comment(State(st): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response {
    moderate(&st, &h, id, &f, "approve")
}
pub async fn spam_comment(State(st): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response {
    moderate(&st, &h, id, &f, "spam")
}
pub async fn delete_comment(State(st): State<AppState>, h: HeaderMap, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response {
    moderate(&st, &h, id, &f, "delete")
}

// ---------- custom post types ----------
pub async fn types_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let (types, counts) = {
        let c = state.db();
        let types = db::list_types(&c);
        let counts: Vec<i64> = types.iter().map(|t| c.query_row(
            "SELECT COUNT(*) FROM posts WHERE kind=?1", [&t.slug], |r| r.get(0)).unwrap_or(0)).collect();
        (types, counts)
    };
    let rows: String = types.iter().zip(&counts).map(|(t, n)| format!(
        r#"<tr><td><strong>{}</strong></td><td class="muted">{}</td><td>{n}</td>
           <td><a href="/admin/posts?kind={}">Entries</a> ·
               <a href="/admin/posts/new?kind={}">+ New</a> ·
               <a href="/type/{}" target="_blank">Archive ↗</a></td>
           <td>{}</td></tr>"#,
        esc(&t.label), esc(&t.slug), esc(&t.slug), esc(&t.slug), esc(&t.slug),
        if s.user.is_admin() { format!(
            r#"<form method="post" action="/admin/types/{}/delete" data-confirm="Delete this type?">
                 <input type="hidden" name="csrf" value="{}">
                 <button class="btn danger" type="submit">Delete</button></form>"#, t.id, s.csrf)
        } else { String::new() })).collect();
    let add_form = if s.user.is_admin() { format!(
        r#"<div class="card"><h2>Register custom post type</h2>
           <form method="post" action="/admin/types">
             <input type="hidden" name="csrf" value="{}">
             <label>Label</label><input name="label" required placeholder="Products">
             <label>Slug <span class="muted">(lowercase letters, numbers, hyphens)</span></label>
             <input name="slug" required placeholder="products">
             <button class="btn" type="submit">Register type</button></form></div>"#, s.csrf)
    } else {
        r#"<p class="muted">Only admins register new types. You can add entries to existing ones.</p>"#.to_string()
    };
    layout("Post types", Some(&s.user), &s.csrf, &format!(
        r#"<h1>Custom post types</h1>{add_form}
           <div class="card"><table><tr><th>Label</th><th>Slug</th><th>Entries</th><th></th><th></th></tr>
           {rows}</table>{}</div>"#,
        if types.is_empty() { "<p class=\"muted\">No custom types yet — just posts and pages.</p>" } else { "" }
    )).into_response()
}

#[derive(Deserialize)]
pub struct TypeForm { #[serde(default)] csrf: String, label: String, slug: String }

pub async fn create_type(State(state): State<AppState>, headers: HeaderMap, Form(f): Form<TypeForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if !s.user.is_admin() { return forbidden("Only admins register post types."); }
    let label = f.label.trim();
    let slug = f.slug.trim().to_ascii_lowercase();
    if label.is_empty() || label.chars().count() > 100 {
        return forbidden("Label is required (max 100 characters).");
    }
    let valid_slug = (2..=50).contains(&slug.len())
        && slug.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.starts_with('-') && !slug.ends_with('-') && !slug.contains("--");
    if !valid_slug {
        return forbidden("Slug must be 2-50 chars: lowercase letters, numbers, single hyphens.");
    }
    if db::is_reserved_slug(&slug) {
        return forbidden("That slug is reserved by RustyWP routes.");
    }
    let c = state.db();
    if db::kind_exists(&c, &slug) {
        return forbidden("That post type already exists.");
    }
    // Avoid ambiguity with an existing post/page slug at /{slug}.
    if c.query_row("SELECT EXISTS(SELECT 1 FROM posts WHERE slug=?1)", [&slug],
                   |r| r.get::<_, bool>(0)).unwrap_or(false) {
        return forbidden("A post or page already uses that slug.");
    }
    if c.execute("INSERT INTO post_types(slug,label) VALUES(?1,?2)",
                 rusqlite::params![slug, label]).is_err() {
        return forbidden("Could not register the type.");
    }
    redirect("/admin/types")
}

pub async fn delete_type(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if !s.user.is_admin() { return forbidden("Only admins delete post types."); }
    let c = state.db();
    let slug: Option<String> = c.query_row(
        "SELECT slug FROM post_types WHERE id=?1", [id], |r| r.get(0)).ok();
    if let Some(slug) = slug {
        let n: i64 = c.query_row("SELECT COUNT(*) FROM posts WHERE kind=?1", [&slug],
                                 |r| r.get(0)).unwrap_or(0);
        if n > 0 {
            return forbidden("This type still has entries. Delete or move them first.");
        }
        c.execute("DELETE FROM post_types WHERE id=?1", [id]).ok();
    }
    redirect("/admin/types")
}

// ---------- themes + customizer (admin only, chunk 3) ----------
pub(crate) fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<auth::Session, Response> {
    let s = require(state, headers)?;
    if s.user.is_admin() { Ok(s) }
    else { Err(forbidden("Only admins manage themes, plugins and the customizer.")) }
}

pub async fn themes_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let active = theme::active_slug(&state);
    let themes = theme::discover(&state.themes);
    let cards: String = themes.iter().map(|t| {
        let m = t.manifest.as_ref();
        let meta = match m {
            Some(m) => format!(
                r#"<p class="muted">v{} · by {} · slug <code>{}</code>{}</p><p>{}</p>"#,
                esc(if m.version.is_empty() { "—" } else { &m.version }),
                esc(if m.author.is_empty() { "unknown" } else { &m.author }),
                esc(&t.slug),
                m.parent.as_ref().map(|p| format!(" · child of <code>{}</code>", esc(p)))
                    .unwrap_or_default(),
                esc(&m.description)),
            None => format!(r#"<p class="muted">slug <code>{}</code></p>"#, esc(&t.slug)),
        };
        let badges = format!("{}{}",
            if t.slug == active && t.is_valid() { r#" <span class="badge approved">active</span>"# } else { "" },
            if t.builtin { r#" <span class="badge">built-in</span>"# } else { "" });
        let error = t.error.as_ref()
            .map(|e| format!(r#"<p class="err">{} {}</p>"#, icons::icon("triangle-alert"), esc(e))).unwrap_or_default();
        let action = if t.is_valid() && t.slug != active {
            format!(r#"<form method="post" action="/admin/themes/{}/activate">
                <input type="hidden" name="csrf" value="{}">
                <button class="btn" type="submit">Activate</button></form>"#,
                esc(&t.slug), s.csrf)
        } else { String::new() };
        let shot = t.screenshot_url().map(|u| format!(
            r#"<p><img src="{}" alt="{} preview" style="width:100%;border-radius:12px"></p>"#,
            esc(&u), esc(t.display_name()))).unwrap_or_default();
        format!(r#"<div class="card"><h2>{}{badges}</h2>{shot}{meta}{error}{action}</div>"#,
            esc(t.display_name()))
    }).collect();
    layout("Themes", Some(&s.user), &s.csrf, &format!(
        r#"<h1>Themes</h1>
           <p class="muted">Active theme: <strong>{}</strong> ·
             <a href="/admin/customizer">Open the customizer</a> to change title,
             tagline, accent color, logo and footer.</p>
           <div class="grid">{cards}</div>
           <div class="card"><h2>Install theme (.zip)</h2>
             <form method="post" action="/admin/themes/upload" enctype="multipart/form-data">
               <input type="hidden" name="csrf" value="{}">
               <label>Theme zip <span class="muted">(theme.toml + templates/*.html + style.css · max 10 MB)</span></label>
               <input type="file" name="file" accept=".zip" required>
               <button class="btn" type="submit">Upload &amp; install</button></form>
             <p class="muted">Or drop a theme folder into <code>{}</code> and reload this page.
               Templates cannot run code; every variable is autoescaped.</p></div>"#,
        esc(&active), s.csrf, esc(&state.themes.display().to_string()))).into_response()
}

pub async fn activate_theme(State(state): State<AppState>, headers: HeaderMap,
                            Path(slug): Path<String>, Form(f): Form<CsrfForm>) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if theme::find_valid(&state.themes, &slug).is_none() {
        return forbidden("That theme is not installed or is invalid (check its theme.toml / parent).");
    }
    { let c = state.db(); db::set_setting(&c, "active_theme", &slug); }
    redirect("/admin/themes")
}

/// Zip upload: buffer with a hard cap, verify CSRF, return the bytes.
/// Field order is attacker-controlled, so nothing persists pre-CSRF.
pub(crate) async fn read_upload(s: &auth::Session, mut mp: Multipart, max_bytes: usize, what: &str) -> Result<Vec<u8>, Response> {
    let (mut csrf_ok, mut pending): (bool, Option<Vec<u8>>) = (false, None);
    loop {
        let field = match mp.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(_) => return Err(forbidden("Upload failed or file too large.")),
        };
        match field.name() {
            Some("csrf") => {
                csrf_ok = field.text().await
                    .map(|t| auth::ct_eq(&t, &s.csrf)).unwrap_or(false);
            }
            Some("file") => {
                if pending.is_some() { return Err(forbidden("Upload one file at a time.")); }
                let mut field = field;
                let mut data = Vec::new();
                loop {
                    match field.chunk().await {
                        Ok(Some(chunk)) => {
                            if data.len() + chunk.len() > max_bytes {
                                return Err(forbidden(&format!("{what} is too large.")));
                            }
                            data.extend_from_slice(&chunk);
                        }
                        Ok(None) => break,
                        Err(_) => return Err(forbidden("Upload failed.")),
                    }
                }
                if data.is_empty() { return Err(forbidden("That file is empty.")); }
                pending = Some(data);
            }
            _ => {}
        }
    }
    if !csrf_ok { return Err(forbidden("Bad CSRF token. Reload the form and try again.")); }
    pending.ok_or_else(|| forbidden("No file was uploaded."))
}

pub async fn upload_theme(State(state): State<AppState>, headers: HeaderMap,
                          mp: Multipart) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let data = match read_upload(&s, mp, 10 * 1024 * 1024, "Zip").await { Ok(d) => d, Err(r) => return r };
    match theme::install_zip(&state.themes, &data) {
        Ok(_slug) => redirect("/admin/themes"),
        Err(msg) => forbidden(&msg),
    }
}

// ---------- plugins (admin only, chunk 4) ----------
pub async fn plugins_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let plugins = plugin::discover(&state);
    let cards: String = if plugins.is_empty() {
        r#"<div class="card"><p class="muted">No plugins installed yet. Rusty is carrying everything himself. 🦀</p></div>"#.to_string()
    } else {
        plugins.iter().map(|p| {
            let meta = match &p.manifest {
                Some(m) => {
                    let perms = if m.permissions.is_empty() {
                        "<span class=\"badge approved\">no permissions</span>".to_string()
                    } else {
                        m.permissions.iter()
                            .map(|x| format!(r#"<span class="badge">{}</span>"#, esc(x)))
                            .collect::<Vec<_>>().join(" ")
                    };
                    let domains = if m.http_domains.is_empty() { String::new() } else {
                        format!(r#"<p class="muted">http domains: <code>{}</code></p>"#,
                                esc(&m.http_domains.join(", ")))
                    };
                    let hooks = if m.hooks.is_empty() { "all".to_string() }
                        else { m.hooks.join(", ") };
                    let filters = if m.filters.is_empty() { "none".to_string() }
                        else { format!("{} (priority {})", m.filters.join(", "), m.priority) };
                    format!(r#"<p class="muted">v{} · by {} · slug <code>{}</code></p>
                               <p>{}</p><p>Permissions: {perms}</p>{domains}
                               <p class="muted">Hooks: {} · Filters: {}</p>"#,
                        esc(if m.version.is_empty() { "—" } else { &m.version }),
                        esc(if m.author.is_empty() { "unknown" } else { &m.author }),
                        esc(&p.slug), esc(&m.description),
                        esc(&hooks), esc(&filters))
                }
                None => format!(r#"<p class="muted">slug <code>{}</code></p>"#, esc(&p.slug)),
            };
            let badges = if p.active && p.is_valid() {
                r#" <span class="badge approved">active</span>"#
            } else { "" };
            let error = p.error.as_ref()
                .map(|e| format!(r#"<p class="err">{} {}</p>"#, icons::icon("triangle-alert"), esc(e))).unwrap_or_default();
            let action = if p.is_valid() {
                let (verb, label, cls) = if p.active {
                    ("deactivate", "Deactivate", "btn ghost")
                } else { ("activate", "Activate", "btn") };
                format!(r#"<form method="post" action="/admin/plugins/{}/{verb}">
                    <input type="hidden" name="csrf" value="{}">
                    <button class="{cls}" type="submit">{label}</button></form>"#,
                    esc(&p.slug), s.csrf)
            } else { String::new() };
            format!(r#"<div class="card"><h2>{}{badges}</h2>{meta}{error}{action}</div>"#,
                esc(p.display_name()))
        }).collect()
    };
    let logs: String = plugin::recent_logs(&state, 20).iter().map(|(slug, level, msg, at)| {
        format!(r#"<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td class="muted">{}</td></tr>"#,
            esc(slug), esc(level), esc(msg), esc(at))
    }).collect();
    let logs_card = if logs.is_empty() { String::new() } else {
        format!(r#"<div class="card"><h2>Recent plugin log</h2>
            <table><tr><th>Plugin</th><th>Level</th><th>Message</th><th>When (UTC)</th></tr>{logs}</table></div>"#)
    };
    layout("Plugins", Some(&s.user), &s.csrf, &format!(
        r#"<h1>Plugins</h1>
           <p class="muted">Plugins run in a WebAssembly sandbox: no filesystem,
             no network, only the permissions shown below. A broken plugin
             cannot take the site down.</p>
           <div class="grid">{cards}</div>
           <div class="card"><h2>Install plugin (.zip)</h2>
             <form method="post" action="/admin/plugins/upload" enctype="multipart/form-data">
               <input type="hidden" name="csrf" value="{}">
               <label>Plugin zip <span class="muted">(plugin.toml + plugin.wasm · max 10 MB)</span></label>
               <input type="file" name="file" accept=".zip" required>
               <button class="btn" type="submit">Upload &amp; install</button></form>
             <p class="muted">Or drop a plugin folder into <code>{}</code> and reload.
               Installed plugins start inactive — review their permissions, then activate.</p></div>
           {logs_card}"#,
        s.csrf, esc(&state.plugins.display().to_string()))).into_response()
}

async fn set_plugin_active(state: AppState, headers: HeaderMap, slug: String,
                           f: CsrfForm, active: bool) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    match plugin::set_active(&state, &slug, active) {
        Ok(()) => redirect("/admin/plugins"),
        Err(msg) => forbidden(&msg),
    }
}

pub async fn activate_plugin(State(state): State<AppState>, headers: HeaderMap,
                             Path(slug): Path<String>, Form(f): Form<CsrfForm>) -> Response {
    set_plugin_active(state, headers, slug, f, true).await
}

pub async fn deactivate_plugin(State(state): State<AppState>, headers: HeaderMap,
                               Path(slug): Path<String>, Form(f): Form<CsrfForm>) -> Response {
    set_plugin_active(state, headers, slug, f, false).await
}

pub async fn upload_plugin(State(state): State<AppState>, headers: HeaderMap,
                           mp: Multipart) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let data = match read_upload(&s, mp, 10 * 1024 * 1024, "Zip").await { Ok(d) => d, Err(r) => return r };
    match plugin::install_zip(&state.plugins, &data) {
        Ok(_slug) => redirect("/admin/plugins"),
        Err(msg) => forbidden(&msg),
    }
}

pub async fn customizer_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let (custom, logos) = {
        let c = state.db();
        let mut st = c.prepare(
            "SELECT filename,original_name FROM media
             WHERE mime LIKE 'image/%' ORDER BY id DESC LIMIT 100").unwrap();
        let logos: Vec<(String, String)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap().filter_map(|x| x.ok()).collect();
        (theme::load_customizer(&c), logos)
    };
    let mut options = format!(r#"<option value=""{}>— no logo —</option>"#,
        if custom.logo.is_empty() { " selected" } else { "" });
    if !custom.logo.is_empty() && !custom.logo.starts_with("/uploads/") {
        options += &format!(r#"<option value="{}" selected>{} (current)</option>"#,
            esc(&custom.logo), esc(&custom.logo));
    }
    for (file, orig) in &logos {
        let url = format!("/uploads/{file}");
        options += &format!(r#"<option value="{}"{}>{}</option>"#,
            esc(&url), if url == custom.logo { " selected" } else { "" }, esc(orig));
    }
    layout("Customizer", Some(&s.user), &s.csrf, &format!(
        r#"<h1>Customizer</h1>
           <p class="muted">Applied to the active theme (<strong>{}</strong>) immediately.
             <a href="/" target="_blank">View site</a></p>
           <div class="two-col"><div class="card">
           <form method="post" action="/admin/customizer" id="customizer-form">
             <input type="hidden" name="csrf" value="{}">
             <label>Site title</label>
             <input name="site_title" required maxlength="200" value="{}">
             <label>Tagline</label>
             <input name="tagline" maxlength="200" value="{}"
                    placeholder="Your WordPress site, rebuilt in Rust.">
             <label>Accent color</label>
             <div class="editor-bar">
               <input type="color" id="accent-picker" value="{}" aria-label="Pick accent color">
               <input name="accent_color" id="accent-text" required maxlength="7" value="{}" style="max-width:140px;margin:0">
             </div>
             <label>Logo <span class="muted">(from the media library)</span></label>
             <select name="logo_url" id="logo-select">{options}</select>
             <p><img id="logo-preview" src="{}" alt="Logo preview"
                style="max-height:80px;{}"></p>
             <label>Footer text</label>
             <input name="footer_text" maxlength="300" value="{}">
             <button class="btn" type="submit">Save &amp; apply</button>
           </form></div>
           <div class="card"><h2>Live preview</h2>
             <p class="muted">Your homepage as visitors see it. Save to apply changes, then preview refreshes.</p>
             <iframe class="preview-frame" src="/" title="Site preview"></iframe></div></div>"#,
        esc(&theme::active_slug(&state)), s.csrf, esc(&custom.title),
        esc(&custom.tagline), esc(&custom.accent), esc(&custom.accent),
        esc(&custom.logo),
        if custom.logo.is_empty() { "display:none" } else { "" },
        esc(&custom.footer))).into_response()
}

#[derive(Deserialize)]
pub struct CustomizerForm {
    #[serde(default)] csrf: String,
    site_title: String, tagline: String, accent_color: String,
    logo_url: String, footer_text: String,
}

pub async fn save_customizer(State(state): State<AppState>, headers: HeaderMap,
                             Form(f): Form<CustomizerForm>) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let title = f.site_title.trim();
    if title.is_empty() || title.chars().count() > 200 {
        return forbidden("Site title is required (max 200 characters).");
    }
    let tagline = f.tagline.trim();
    if tagline.chars().count() > 200 {
        return forbidden("Tagline is too long (max 200 characters).");
    }
    let accent = f.accent_color.trim();
    if !theme::valid_accent(accent) {
        return forbidden("Accent color must be a hex color like #FF6B4A.");
    }
    let logo = f.logo_url.trim();
    if !theme::valid_logo_url(logo) {
        return forbidden("Logo must be an uploaded media file or an https:// URL.");
    }
    let footer = f.footer_text.trim();
    if footer.chars().count() > 300 {
        return forbidden("Footer text is too long (max 300 characters).");
    }
    {
        let c = state.db();
        db::set_setting(&c, "site_title", title);
        db::set_setting(&c, "tagline", tagline);
        db::set_setting(&c, "accent_color", accent);
        db::set_setting(&c, "logo_url", logo);
        db::set_setting(&c, "footer_text", footer);
    }
    redirect("/admin/customizer")
}

// ---------- API keys for MCP (admin only, chunk 6) ----------
fn api_keys_body(state: &AppState, csrf: &str, notice: &str) -> String {
    let (keys, audit) = {
        let c = state.db();
        (crate::mcp::list_keys(&c), crate::mcp::recent_audit(&c, 20))
    };
    let rows: String = keys.iter().map(|k| {
        let status = if k.revoked_at.is_some() {
            "<span class=\"badge spam\">revoked</span>".to_string()
        } else {
            format!(r#"<form method="post" action="/admin/api-keys/{}/revoke" class="inline" data-confirm="Revoke this key? Agents using it stop working immediately."><input type="hidden" name="csrf" value="{csrf}"><button class="btn danger" type="submit">Revoke</button></form>"#, k.id)
        };
        format!("<tr><td><strong>{}</strong><br><span class=\"muted\">{}…</span></td><td>{}</td><td>{}</td><td>{}</td><td>{status}</td></tr>",
            esc(&k.name), esc(&k.prefix), esc(&k.scope), esc(&k.created_at),
            esc(k.last_used_at.as_deref().unwrap_or("never")))
    }).collect();
    let audit_rows: String = audit.iter().map(|a| format!(
        "<tr><td>{}</td><td>{}</td><td>{}{}</td><td>{}</td><td class=\"muted\">{}</td></tr>",
        esc(&a.created_at), esc(&a.key_name), esc(&a.method),
        if a.tool.is_empty() { String::new() } else { format!(" · {}", esc(&a.tool)) },
        if a.ok { "ok" } else { "error" }, esc(&a.detail))).collect();
    format!(r#"<h1>API Keys 🦀</h1>
       <p class="muted">Keys let AI agents use this site over MCP (<code>POST /mcp</code>).
       Read keys see published content only. Write keys can also create
       <strong>drafts</strong> — a human always publishes. Keys are shown once
       and stored hashed; revoke any time.</p>{notice}
       <div class="card"><h2>New key</h2>
       <form method="post" action="/admin/api-keys">
         <input type="hidden" name="csrf" value="{csrf}">
         <label>Name <span class="muted">(which agent/tool is this for?)</span></label>
         <input name="name" required maxlength="80" placeholder="e.g. Claude Code on my laptop">
         <label>Scope</label><select name="scope">
           <option value="read">Read only</option>
           <option value="write">Read + create drafts</option></select>
         <button class="btn" type="submit">Create key</button></form></div>
       <div class="card"><h2>Keys</h2><table>
         <tr><th>Name</th><th>Scope</th><th>Created</th><th>Last used</th><th></th></tr>{rows}</table></div>
       <div class="card"><h2>Recent MCP activity</h2><table>
         <tr><th>When (UTC)</th><th>Key</th><th>Call</th><th>Result</th><th>Detail</th></tr>{audit_rows}</table></div>"#)
}

pub async fn api_keys_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if !s.user.is_admin() { return forbidden("Only admins manage API keys."); }
    layout("API Keys", Some(&s.user), &s.csrf,
           &api_keys_body(&state, &s.csrf, "")).into_response()
}

#[derive(Deserialize)]
pub struct ApiKeyForm { #[serde(default)] csrf: String, name: String, scope: String }

pub async fn create_api_key(State(state): State<AppState>, headers: HeaderMap,
                            Form(f): Form<ApiKeyForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if !s.user.is_admin() { return forbidden("Only admins manage API keys."); }
    let created = { let c = state.db();
        crate::mcp::create_key(&c, &f.name, &f.scope, s.user.id) };
    match created {
        Ok((_, plain)) => {
            // Plaintext shown exactly once, on this response only.
            let notice = format!(r#"<div class="card"><h2>Copy your key now 🦀</h2>
                <p>It will not be shown again. Store it in your agent's secret config, never in git.</p>
                <p><code style="word-break:break-all">{}</code></p></div>"#, esc(&plain));
            layout("API Keys", Some(&s.user), &s.csrf,
                   &api_keys_body(&state, &s.csrf, &notice)).into_response()
        }
        Err(e) => forbidden(&e),
    }
}

pub async fn revoke_api_key(State(state): State<AppState>, headers: HeaderMap,
                            Path(id): Path<i64>, Form(f): Form<CsrfForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    if !s.user.is_admin() { return forbidden("Only admins manage API keys."); }
    { let c = state.db(); crate::mcp::revoke_key(&c, id); }
    redirect("/admin/api-keys")
}

/// Block editor JS (chunk 9): vanilla, no deps, CSP-safe external file.
/// State = blocks array; hidden #blocks-json is the submit payload;
/// #raw-content stays as the no-JS / corruption fallback.
pub const EDITOR_JS: &str = include_str!("editor.js");
/// Vendored Editor.js + official tools (Apache-2.0, THIRD-PARTY-LICENSES.md)
/// concatenated with our glue; served same-origin for CSP script-src 'self'.
pub const EDITORJS_JS: &str = concat!(
    include_str!("../vendor/editorjs/editorjs.umd.js"), "\n;\n",
    include_str!("../vendor/editorjs/header.umd.js"), "\n;\n",
    include_str!("../vendor/editorjs/list.umd.js"), "\n;\n",
    include_str!("../vendor/editorjs/quote.umd.js"), "\n;\n",
    include_str!("../vendor/editorjs/code.umd.js"), "\n;\n",
    include_str!("../vendor/editorjs/delimiter.umd.js"), "\n;\n",
    include_str!("../vendor/editorjs/table.umd.js"), "\n;\n",
    include_str!("../vendor/editorjs/inline-code.umd.js"), "\n;\n",
    include_str!("../vendor/editorjs/marker.umd.js"), "\n;\n",
    include_str!("editorjs-glue.js"));

// ---------- registry (admin only, chunk 10) ----------
#[derive(Deserialize)]
pub struct RegistryQuery {
    #[serde(default)] pub q: String,
    #[serde(default, rename = "type")] pub kind: String,
    #[serde(default)] pub installed: String,
}

pub async fn registry_page(State(state): State<AppState>, headers: HeaderMap,
                           Query(query): Query<RegistryQuery>) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    let source = crate::registry::registry_source(&state);
    let policy = crate::registry::Policy::from_env();
    let fetch_source = source.clone();
    let result = tokio::task::spawn_blocking(move ||
        crate::registry::fetch_index(&fetch_source, policy)).await
        .unwrap_or_else(|_| Err("registry fetch failed".into()));
    let notice = if query.installed.is_empty() { String::new() } else {
        format!(r#"<div class="card"><p>🦀 Installed <code>{}</code>. Plugins start inactive and themes are not auto-activated — review, then activate.</p></div>"#,
            esc(&query.installed))
    };
    let body = match result {
        Err(e) => format!(r#"<div class="card"><p class="err">Could not load the registry: {}</p>
            <p class="muted">Source: <code>{}</code>. The index must be reachable over HTTPS
            (or a local file for self-hosted registries).</p></div>"#, esc(&e), esc(&source)),
        Ok(index) => {
            let q = query.q.trim().to_ascii_lowercase();
            let cards: String = index.entries.iter()
                .filter(|e| query.kind.is_empty() || e.kind == query.kind)
                .filter(|e| q.is_empty()
                    || e.name.to_ascii_lowercase().contains(&q)
                    || e.slug.contains(&q)
                    || e.description.to_ascii_lowercase().contains(&q)
                    || e.author.to_ascii_lowercase().contains(&q))
                .map(|e| {
                    let installed = crate::registry::is_installed(&state, e);
                    let perms = if e.kind == "plugin" {
                        if e.permissions.is_empty() {
                            r#"<p>Permissions: <span class="badge approved">none</span></p>"#.to_string()
                        } else {
                            format!("<p>Permissions: {}</p>", e.permissions.iter()
                                .map(|p| format!(r#"<span class="badge">{}</span>"#, esc(p)))
                                .collect::<Vec<_>>().join(" "))
                        }
                    } else { String::new() };
                    let action = if installed {
                        r#"<span class="badge approved">installed</span>"#.to_string()
                    } else {
                        format!(r#"<form method="post" action="/admin/registry/install">
                            <input type="hidden" name="csrf" value="{}">
                            <input type="hidden" name="slug" value="{}">
                            <input type="hidden" name="type" value="{}">
                            <button class="btn" type="submit">Install</button></form>"#,
                            s.csrf, esc(&e.slug), esc(&e.kind))
                    };
                    format!(r#"<div class="card"><h2>{} <span class="badge">{}</span>{}</h2>
                        <p class="muted">v{} · by {} · slug <code>{}</code></p>
                        <p>{}</p>{perms}{action}</div>"#,
                        esc(&e.name), esc(&e.kind),
                        if e.example { r#" <span class="badge">example</span>"# } else { "" },
                        esc(&e.version),
                        esc(if e.author.is_empty() { "unknown" } else { &e.author }),
                        esc(&e.slug), esc(&e.description))
                }).collect();
            if cards.is_empty() {
                r#"<div class="card"><p class="muted">No registry entries match. Rusty sniffed twice. 🦀</p></div>"#.to_string()
            } else {
                format!(r#"<div class="grid">{cards}</div>"#)
            }
        }
    };
    layout("Registry", Some(&s.user), &s.csrf, &format!(
        r#"<h1>Registry</h1>
           <p class="muted">Plugins and themes from <code>{}</code>. Downloads are
             HTTPS-only and sha256-verified before install; plugins still run
             in the WASM sandbox with only their declared permissions.</p>
           {notice}
           <div class="card"><form method="get" action="/admin/registry">
             <label>Search</label><input name="q" value="{}" placeholder="name, slug, author…">
             <label>Type</label><select name="type">
               <option value=""{}>All</option>
               <option value="plugin"{}>Plugins</option>
               <option value="theme"{}>Themes</option></select>
             <button class="btn" type="submit">Search</button></form></div>
           {body}
           <div class="card"><h2>Registry source</h2>
             <form method="post" action="/admin/registry/source">
               <input type="hidden" name="csrf" value="{}">
               <label>Index URL <span class="muted">(https://… or a local file path for self-hosted; blank = default {})</span></label>
               <input name="registry_url" value="{}">
               <button class="btn" type="submit">Save source</button></form></div>"#,
        esc(&source), esc(&query.q),
        if query.kind.is_empty() { " selected" } else { "" },
        if query.kind == "plugin" { " selected" } else { "" },
        if query.kind == "theme" { " selected" } else { "" },
        s.csrf, crate::registry::DEFAULT_REGISTRY_URL, esc(&source))).into_response()
}

#[derive(Deserialize)]
pub struct RegistryInstallForm {
    #[serde(default)] pub csrf: String,
    pub slug: String,
    #[serde(rename = "type")] pub kind: String,
}

pub async fn registry_install(State(state): State<AppState>, headers: HeaderMap,
                              Form(f): Form<RegistryInstallForm>) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let source = crate::registry::registry_source(&state);
    let policy = crate::registry::Policy::from_env();
    let st = state.clone();
    let (slug, kind) = (f.slug.clone(), f.kind.clone());
    let result = tokio::task::spawn_blocking(move || {
        let index = crate::registry::fetch_index(&source, policy)?;
        let entry = index.entries.iter()
            .find(|e| e.slug == slug && e.kind == kind)
            .ok_or_else(|| format!("no {kind} '{slug}' in the registry"))?;
        crate::registry::install_entry(&st, entry, policy)
    }).await.unwrap_or_else(|_| Err("registry install failed".into()));
    match result {
        Ok(slug) => redirect(&format!("/admin/registry?installed={slug}")),
        Err(msg) => forbidden(&msg),
    }
}

#[derive(Deserialize)]
pub struct RegistrySourceForm {
    #[serde(default)] pub csrf: String,
    #[serde(default)] pub registry_url: String,
}

pub async fn registry_save_source(State(state): State<AppState>, headers: HeaderMap,
                                  Form(f): Form<RegistrySourceForm>) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let url = f.registry_url.trim();
    if !url.is_empty() {
        if let Err(e) = crate::registry::valid_registry_source(
            url, crate::registry::Policy::from_env()) {
            return forbidden(&format!("Registry source {e}"));
        }
    }
    { let c = state.db(); db::set_setting(&c, "registry_url", url); }
    redirect("/admin/registry")
}

// ---------- chunk 11: account security, updates ----------
fn anon_page(title: &str, body: &str, cookie_name: &str) -> Response {
    let token = auth::random_token();
    let body = body.replace("__CSRF__", &token);
    let mut r = layout(title, None, "", &body).into_response();
    r.headers_mut().insert(header::SET_COOKIE,
        format!("{cookie_name}={token}; Path=/admin; HttpOnly; SameSite=Lax; Max-Age=3600")
            .parse().unwrap());
    r
}
fn anon_csrf_ok(headers: &HeaderMap, name: &str, given: &str) -> bool {
    let cookie = auth::cookie(headers, name).unwrap_or_default();
    !cookie.is_empty() && auth::ct_eq(&cookie, given)
}

fn totp_page(error: bool) -> Response {
    let err = if error { r#"<p class="err">That code did not match. Try again.</p>"# } else { "" };
    anon_page("Two-factor", &format!(r#"<div class="card login"><h1>Two-factor code 🦀</h1>{err}
        <p class="muted">Enter the 6-digit code from your authenticator app, or a recovery code.</p>
        <form method="post" action="/admin/login/totp">
        <input type="hidden" name="csrf" value="__CSRF__">
        <label>Code</label><input name="code" required autocomplete="one-time-code" inputmode="numeric">
        <button class="btn" type="submit">Verify</button></form></div>"#),
        "rustywp_login_csrf")
}

#[derive(Deserialize)]
pub struct TotpForm { #[serde(default)] csrf: String, code: String }

pub async fn login_totp(State(state): State<AppState>, headers: HeaderMap,
                        Form(f): Form<TotpForm>) -> Response {
    if !anon_csrf_ok(&headers, "rustywp_login_csrf", &f.csrf) {
        return forbidden("Bad CSRF token. Reload the form and try again.");
    }
    let pending = auth::cookie(&headers, "rustywp_totp_pending").unwrap_or_default();
    let c = state.db();
    let user_id: Option<i64> = if pending.is_empty() { None } else {
        c.query_row("SELECT user_id FROM totp_pending
                     WHERE token_hash=?1 AND expires_at > datetime('now')",
                    [auth::token_hash(&pending)], |r| r.get(0)).ok()
    };
    let Some(user_id) = user_id else { return redirect("/admin/login") };
    if !account::verify_login_code(&c, user_id, f.code.trim()) {
        if account::totp_locked(&c, user_id) {
            // Cap hit: burn the pending token, force a fresh login.
            c.execute("DELETE FROM totp_pending WHERE user_id=?1", [user_id]).ok();
            return redirect("/admin/login");
        }
        // Count as a login failure for throttling.
        if let Ok(name) = c.query_row("SELECT username FROM users WHERE id=?1",
                                      [user_id], |r| r.get::<_, String>(0)) {
            c.execute("INSERT INTO login_attempts(username) VALUES(?1)", [&name]).ok();
        }
        return totp_page(true);
    }
    c.execute("DELETE FROM totp_pending WHERE user_id=?1", [user_id]).ok();
    match auth::create_session(&c, user_id) {
        Some((token, _)) => {
            let mut r = redirect("/admin");
            r.headers_mut().insert(header::SET_COOKIE,
                auth::session_cookie_header(&token).parse().unwrap());
            r.headers_mut().append(header::SET_COOKIE,
                "rustywp_totp_pending=; Path=/admin; HttpOnly; SameSite=Lax; Max-Age=0"
                    .parse().unwrap());
            r
        }
        None => login_page(true),
    }
}

pub async fn forgot_form() -> Response {
    anon_page("Forgot password", r#"<div class="card login"><h1>Forgot password 🦀</h1>
        <p class="muted">Give the email on your account. If it matches, a reset link is sent (valid 1 hour).</p>
        <form method="post" action="/admin/forgot-password">
        <input type="hidden" name="csrf" value="__CSRF__">
        <label>Email</label><input name="email" type="email" required autocomplete="email">
        <button class="btn" type="submit">Send reset link</button></form></div>"#,
        "rustywp_login_csrf")
}

#[derive(Deserialize)]
pub struct ForgotForm { #[serde(default)] csrf: String, email: String }

pub async fn forgot_submit(State(state): State<AppState>, headers: HeaderMap,
                           Form(f): Form<ForgotForm>) -> Response {
    if !anon_csrf_ok(&headers, "rustywp_login_csrf", &f.csrf) {
        return forbidden("Bad CSRF token. Reload the form and try again.");
    }
    // Same response whether or not the email exists (no enumeration).
    let reset = { let c = state.db(); account::request_reset(&c, &f.email) };
    if let Some((_uid, email, token)) = reset {
        let base = { let c = state.db(); db::site_url(&c) };
        let link = format!("{base}/admin/reset-password?token={token}");
        let c = state.db();
        let _ = mail::queue(&c, "core", &email, "Reset your RustyWP password",
            &format!("Someone asked to reset your RustyWP password.\n\nOpen this link within 1 hour:\n{link}\n\nIf this was not you, ignore this email — nothing changes.\n"));
        drop(c);
        let state2 = state.clone();
        tokio::task::spawn_blocking(move || {
            let c = state2.db(); mail::drain(&c);
        });
    }
    layout("Forgot password", None, "", r#"<div class="card login"><h1>Check your email 🦀</h1>
        <p>If that email matches an account, a reset link is on its way. It works once and expires in 1 hour.</p>
        <p><a href="/admin/login">← Back to log in</a></p></div>"#).into_response()
}

#[derive(Deserialize)]
pub struct TokenQuery { #[serde(default)] token: String }

pub async fn reset_form(Query(q): Query<TokenQuery>) -> Response {
    anon_page("Reset password", &format!(r#"<div class="card login"><h1>New password 🦀</h1>
        <form method="post" action="/admin/reset-password">
        <input type="hidden" name="csrf" value="__CSRF__">
        <input type="hidden" name="token" value="{}">
        <label>New password (min 8 characters)</label>
        <input name="password" type="password" required minlength="8" autocomplete="new-password">
        <button class="btn" type="submit">Set password</button></form></div>"#,
        esc(&q.token)), "rustywp_login_csrf")
}

#[derive(Deserialize)]
pub struct ResetForm { #[serde(default)] csrf: String, token: String, password: String }

pub async fn reset_submit(State(state): State<AppState>, headers: HeaderMap,
                          Form(f): Form<ResetForm>) -> Response {
    if !anon_csrf_ok(&headers, "rustywp_login_csrf", &f.csrf) {
        return forbidden("Bad CSRF token. Reload the form and try again.");
    }
    let c = state.db();
    match account::consume_reset(&c, &f.token, &f.password) {
        Ok(_) => layout("Reset password", None, "", r#"<div class="card login">
            <h1>Password changed 🦀</h1><p>All old sessions were signed out.</p>
            <p><a class="btn" href="/admin/login">Log in</a></p></div>"#).into_response(),
        Err(e) => layout("Reset password", None, "", &format!(
            r#"<div class="card login"><h1>That link did not work</h1>
               <p class="err">{}</p><p><a href="/admin/forgot-password">Ask for a new link</a></p></div>"#,
            esc(&e))).into_response(),
    }
}

fn profile_body(s: &auth::Session, state: &AppState, notice: &str) -> String {
    let (email, totp_on, pending_secret) = { let c = state.db();
        c.query_row("SELECT email,totp_enabled,totp_secret FROM users WHERE id=?1",
                    [s.user.id], |r| Ok((r.get::<_, String>(0)?,
                                         r.get::<_, i64>(1)? != 0,
                                         r.get::<_, String>(2)?)))
            .unwrap_or_default() };
    let totp_html = if totp_on {
        format!(r#"<p><span class="badge approved">2FA on</span></p>
          <form method="post" action="/admin/profile/totp/disable">
            <input type="hidden" name="csrf" value="{}">
            <label>Password (to turn 2FA off)</label>
            <input name="password" type="password" required autocomplete="current-password">
            <button class="btn danger" type="submit">Turn off 2FA</button></form>"#, s.csrf)
    } else if !pending_secret.is_empty() {
        let url = account::otpauth_url(&s.user.username, &pending_secret, "RustyWP");
        format!(r#"<p>Add this secret to your authenticator app, then confirm with a code:</p>
          <p><code>{}</code></p><p class="muted">{}</p>
          <form method="post" action="/admin/profile/totp/confirm">
            <input type="hidden" name="csrf" value="{}">
            <label>6-digit code</label><input name="code" required inputmode="numeric" autocomplete="one-time-code">
            <button class="btn" type="submit">Confirm 2FA</button></form>"#,
            esc(&pending_secret), esc(&url), s.csrf)
    } else {
        format!(r#"<p class="muted">Two-factor authentication is off. Turn it on so a stolen
          password alone cannot get in.</p>
          <form method="post" action="/admin/profile/totp/begin">
            <input type="hidden" name="csrf" value="{}">
            <button class="btn" type="submit">Set up 2FA</button></form>"#, s.csrf)
    };
    format!(r#"<h1>Profile</h1>{notice}
      <div class="card"><h2>{} ({})</h2>
        <form method="post" action="/admin/profile">
          <input type="hidden" name="csrf" value="{}">
          <label>Email <span class="muted">(password resets go here)</span></label>
          <input name="email" type="email" value="{}">
          <label>New password <span class="muted">(blank = keep current)</span></label>
          <input name="password" type="password" minlength="8" autocomplete="new-password">
          <button class="btn" type="submit">Save profile</button></form></div>
      <div class="card"><h2>Two-factor authentication</h2>{totp_html}
        <p class="muted">Honest note: the 2FA secret is stored in the database (not encrypted
        at rest) — protect your DB file and backups like passwords.</p></div>"#,
        esc(&s.user.username), esc(&s.user.role), s.csrf, esc(&email))
}

pub async fn profile_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    layout("Profile", Some(&s.user), &s.csrf, &profile_body(&s, &state, "")).into_response()
}

#[derive(Deserialize)]
pub struct ProfileForm { #[serde(default)] csrf: String, email: String,
                         #[serde(default)] password: String }

pub async fn profile_save(State(state): State<AppState>, headers: HeaderMap,
                          Form(f): Form<ProfileForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let email = f.email.trim();
    if !email.is_empty() && !mail::valid_email(email) {
        return forbidden("That email address does not look valid.");
    }
    let c = state.db();
    c.execute("UPDATE users SET email=?1 WHERE id=?2",
              rusqlite::params![email, s.user.id]).ok();
    if !f.password.is_empty() {
        if f.password.chars().count() < 8 { return forbidden("Password must be at least 8 characters."); }
        let hash = match auth::hash_password(&f.password) { Ok(h) => h, Err(_) => return forbidden("Hashing failed.") };
        c.execute("UPDATE users SET password_hash=?1 WHERE id=?2",
                  rusqlite::params![hash, s.user.id]).ok();
        // Sign out other sessions, keep this one.
        if let Some((tok, _, _)) = auth::session_row(&c, &headers) {
            c.execute("DELETE FROM sessions WHERE user_id=?1 AND token<>?2",
                      rusqlite::params![s.user.id, tok]).ok();
        }
    }
    redirect("/admin/profile")
}

pub async fn totp_begin(State(state): State<AppState>, headers: HeaderMap,
                        Form(f): Form<CsrfForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    { let c = state.db(); account::begin_enroll(&c, s.user.id); }
    redirect("/admin/profile")
}

#[derive(Deserialize)]
pub struct CodeForm { #[serde(default)] csrf: String, code: String }

pub async fn totp_confirm(State(state): State<AppState>, headers: HeaderMap,
                          Form(f): Form<CodeForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let result = { let c = state.db(); account::confirm_enroll(&c, s.user.id, f.code.trim()) };
    match result {
        Ok(codes) => {
            let list: String = codes.iter().map(|c| format!("<li><code>{}</code></li>", esc(c))).collect();
            let notice = format!(r#"<div class="card"><h2>2FA is on 🦀</h2>
                <p>Save these recovery codes somewhere safe. Each works once, and they are
                shown only now:</p><ul>{list}</ul></div>"#);
            layout("Profile", Some(&s.user), &s.csrf,
                   &profile_body(&s, &state, &notice)).into_response()
        }
        Err(e) => layout("Profile", Some(&s.user), &s.csrf,
            &profile_body(&s, &state, &format!(r#"<p class="err">{}</p>"#, esc(&e)))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct PasswordForm { #[serde(default)] csrf: String, password: String }

pub async fn totp_disable(State(state): State<AppState>, headers: HeaderMap,
                          Form(f): Form<PasswordForm>) -> Response {
    let s = match require(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let ok = { let c = state.db(); account::disable(&c, s.user.id, &f.password) };
    if ok { redirect("/admin/profile") }
    else {
        layout("Profile", Some(&s.user), &s.csrf,
            &profile_body(&s, &state, r#"<p class="err">Wrong password — 2FA stays on.</p>"#)).into_response()
    }
}

pub async fn drain_mail(State(state): State<AppState>, headers: HeaderMap,
                        Form(f): Form<CsrfForm>) -> Response {
    let s = match require_admin(&state, &headers) { Ok(s) => s, Err(r) => return r };
    if let Err(r) = check_csrf(&s, &f.csrf) { return r; }
    let state2 = state.clone();
    let report = tokio::task::spawn_blocking(move || {
        let c = state2.db(); mail::drain(&c)
    }).await;
    let msg = match report {
        Ok(r) => format!("Mail: {} sent, {} failed, {} still queued{}.",
            r.sent, r.failed, r.pending,
            if r.configured { "" } else { " (SMTP not configured)" }),
        Err(_) => "Mail drain failed.".to_string(),
    };
    layout("Settings", Some(&s.user), &s.csrf, &format!(
        r#"<h1>Settings</h1><div class="card"><p>{}</p>
           <p><a class="btn" href="/admin/settings">← Settings</a></p></div>"#,
        esc(&msg))).into_response()
}

pub async fn updates_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let s = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Network checks off the async runtime; failures shown honestly.
    let state2 = state.clone();
    let (core, registry_rows) = tokio::task::spawn_blocking(move || {
        let core = updates::latest_release();
        let source = registry::registry_source(&state2);
        let rows =
            match registry::fetch_index(&source, registry::Policy::from_env()) {
                Ok(index) => {
                    let mut installed: Vec<(String, String, String)> = plugin::discover(&state2)
                        .into_iter()
                        .filter_map(|p| {
                            p.manifest
                                .map(|m| ("plugin".to_string(), p.slug, m.version))
                        })
                        .collect();
                    installed.extend(theme::discover(&state2.themes).into_iter().filter_map(|t| {
                        t.manifest.map(|m| ("theme".to_string(), t.slug, m.version))
                    }));
                    updates::registry_updates(&index.entries, &installed)
                }
                Err(_) => vec![],
            };
        (core, rows)
    })
    .await
    .unwrap_or_else(|_| (Err("update check failed".into()), vec![]));
    let core_html = match &core {
        Ok(rel) if updates::is_newer(&rel.latest, updates::CURRENT) => {
            let action = if let Some(blocker) = updates::current_exe_blocker() {
                format!(
                    r#"<p class="err">{}</p><pre>{}</pre>"#,
                    esc(&blocker),
                    esc(&updates::self_update_instructions())
                )
            } else if rel.asset.is_some() {
                let docker = updates::environment_warning()
                    .map(|w| format!(r#"<p class="muted">{}</p>"#, esc(w)))
                    .unwrap_or_default();
                format!(
                    r#"<form method="post" action="/admin/updates/apply"
                    data-confirm="Download RustyWP {} and replace this binary? The current version is kept as a backup, and you restart RustyWP afterwards to finish.">
                    <input type="hidden" name="csrf" value="{}">
                    <button class="btn" type="submit">Update to latest</button></form>
                    <p class="muted">Downloads the official binary for this system from
                    GitHub, verifies its checksum before installing, and keeps the current
                    binary as <code>rustywp.bak-{}</code> for rollback. This process keeps
                    serving {} until you restart it.</p>{docker}"#,
                    esc(&rel.latest),
                    s.csrf,
                    updates::CURRENT,
                    updates::CURRENT
                )
            } else {
                format!(
                    r#"<p class="muted">That release has no checksum-verified binary
                    for this system, so one-click update is not offered.</p><pre>{}</pre>"#,
                    esc(&updates::self_update_instructions())
                )
            };
            format!(
                r#"<p><span class="badge pending">Update available</span>
                RustyWP {} → <strong>{}</strong></p>
                <p><a href="{}" target="_blank" rel="noopener">Release notes ↗</a></p>
                {action}"#,
                updates::CURRENT,
                esc(&rel.latest),
                esc(&rel.notes_url)
            )
        }
        Ok(rel) => format!(
            r#"<p><span class="badge approved">Up to date</span>
            You run RustyWP {}; the latest release is {}.</p>"#,
            updates::CURRENT,
            esc(&rel.latest)
        ),
        Err(e) => format!(
            r#"<p class="muted">Could not check for core updates ({}).
            You run RustyWP {}. <a href="{}" target="_blank" rel="noopener">Releases ↗</a></p>"#,
            esc(e),
            updates::CURRENT,
            updates::RELEASES_URL
        ),
    };
    let reg_html = if registry_rows.is_empty() {
        "<p class=\"muted\">No plugin/theme updates found in the registry.</p>".to_string()
    } else {
        let rows: String = registry_rows
            .iter()
            .map(|(slug, cur, new)| {
                format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                    esc(slug),
                    esc(cur),
                    esc(new)
                )
            })
            .collect();
        format!(
            r#"<table><tr><th>Package</th><th>Installed</th><th>Available</th></tr>{rows}</table>
            <p class="muted">Install the new version from Admin → Registry (checksum-verified).</p>"#
        )
    };
    layout(
        "Updates",
        Some(&s.user),
        &s.csrf,
        &format!(
            r#"<h1>Updates</h1><div class="card"><h2>Core</h2>{core_html}</div>
           <div class="card"><h2>Plugins &amp; themes</h2>{reg_html}</div>"#
        ),
    )
    .into_response()
}

/// One-click self-update: admin role + CSRF only. The download,
/// checksum verification and atomic binary swap live in
/// `updates::perform_self_update`; this handler only gates, runs it
/// off the async runtime, and reports honestly — including that a
/// restart is still required (the old process keeps serving).
pub async fn updates_apply(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<CsrfForm>,
) -> Response {
    let s = match require_admin(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&s, &f.csrf) {
        return r;
    }
    let username = s.user.username.clone();
    let result = tokio::task::spawn_blocking(updates::perform_self_update).await
        .unwrap_or_else(|_| Err("The update stopped unexpectedly. Nothing was                                  changed; try again.".to_string()));
    let body = match &result {
        Ok(updates::UpdateOutcome::Updated { from, to, backup }) => {
            eprintln!("[rustywp] updates: admin {username} self-updated {from} -> {to}");
            format!(
                r#"<h1>Update installed 🦀</h1><div class="card">
                <p><span class="badge pending">Restart needed</span>
                RustyWP <strong>{}</strong> is installed; this process is still
                serving {} until you restart it.</p>
                <p>Restart RustyWP the way you normally start it (service, container,
                or terminal), then reload this page — it should show {}.</p>
                <p class="muted">The previous binary is kept at <code>{}</code>.
                If the new version misbehaves after restart, stop RustyWP, put that
                file back in place of the current binary, and start again.</p>
                <p><a class="btn" href="/admin/updates">← Updates</a></p></div>"#,
                esc(to),
                esc(from),
                esc(to),
                esc(&backup.display().to_string())
            )
        }
        Ok(updates::UpdateOutcome::AlreadyLatest { latest }) => format!(
            r#"<h1>Already up to date 🦀</h1><div class="card">
               <p>You run RustyWP {}; the latest release is {}. Nothing was changed.</p>
               <p><a class="btn" href="/admin/updates">← Updates</a></p></div>"#,
            updates::CURRENT,
            esc(latest)
        ),
        Err(e) => {
            eprintln!("[rustywp] updates: admin {username} self-update failed: {e}");
            format!(
                r#"<h1>Update did not happen</h1><div class="card">
                <p class="err">{}</p>
                <p class="muted">You still run RustyWP {}.</p>
                <details><summary>Update manually instead</summary><pre>{}</pre></details>
                <p><a class="btn" href="/admin/updates">← Updates</a></p></div>"#,
                esc(e),
                updates::CURRENT,
                esc(&updates::self_update_instructions())
            )
        }
    };
    layout("Updates", Some(&s.user), &s.csrf, &body).into_response()
}
