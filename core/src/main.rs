// RustyWP core CMS skeleton: posts/pages in SQLite, HTML + REST out.
// This is the target the WP2Rust converter converts INTO.
use axum::{extract::{Path, State}, http::StatusCode, response::Html, routing::get, Json, Router};
use rusqlite::Connection;
use serde::Serialize;
use std::sync::{Arc, Mutex};

#[derive(Serialize, Clone)]
struct Post { id: i64, slug: String, title: String, content: String, kind: String, status: String }
type Db = Arc<Mutex<Connection>>;

fn esc(s:&str)->String{s.replace('&',"&amp;").replace('<',"&lt;").replace('>',"&gt;")}
fn all(db:&Db)->Vec<Post>{
    let c=db.lock().unwrap();
    let mut st=c.prepare("SELECT id,slug,title,content,kind,status FROM posts WHERE status='publish' ORDER BY id DESC").unwrap();
    st.query_map([],|r|Ok(Post{id:r.get(0)?,slug:r.get(1)?,title:r.get(2)?,content:r.get(3)?,kind:r.get(4)?,status:r.get(5)?}))
      .unwrap().filter_map(|x|x.ok()).collect()
}
async fn home(State(db):State<Db>)->Html<String>{
    let items=all(&db).iter().map(|p|format!("<article><h2><a href=\"/{}\">{}</a></h2><div>{}</div></article>",esc(&p.slug),esc(&p.title),p.content)).collect::<Vec<_>>().join("\n");
    Html(format!("<!doctype html><title>RustyWP 🦀</title><h1>RustyWP 🦀</h1>{items}"))
}
async fn single(State(db):State<Db>,Path(slug):Path<String>)->Result<Html<String>,StatusCode>{
    all(&db).into_iter().find(|p|p.slug==slug)
      .map(|p|Html(format!("<!doctype html><title>{}</title><h1>{}</h1><div>{}</div>",esc(&p.title),esc(&p.title),p.content)))
      .ok_or(StatusCode::NOT_FOUND)
}
async fn api_posts(State(db):State<Db>)->Json<Vec<Post>>{Json(all(&db))}

#[tokio::main]
async fn main(){
    let path=std::env::var("RUSTYWP_DB").unwrap_or_else(|_|"rustywp.db".into());
    let conn=Connection::open(&path).expect("open db");
    conn.execute_batch("CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY,slug TEXT UNIQUE,title TEXT,content TEXT,kind TEXT DEFAULT 'post',status TEXT DEFAULT 'publish');
      INSERT OR IGNORE INTO posts(slug,title,content,kind) VALUES('hello-rusty','Hello Rusty 🦀','<p>Your WordPress site, rebuilt in Rust.</p>','post'),
      ('about','About','<p>Carried home by Rusty.</p>','page');").unwrap();
    let app=Router::new().route("/",get(home)).route("/{slug}",get(single)).route("/wp-json/wp/v2/posts",get(api_posts)).with_state(Arc::new(Mutex::new(conn)));
    let port=std::env::var("PORT").unwrap_or_else(|_|"8080".into());
    println!("RustyWP core on http://127.0.0.1:{port}");
    axum::serve(tokio::net::TcpListener::bind(format!("127.0.0.1:{port}")).await.unwrap(),app).await.unwrap();
}
