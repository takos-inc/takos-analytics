/**
 * Ultra-lightweight (< 2 KB) zero-dependency, cookie-less browser tracker served at `GET /t.js`.
 *
 * Privacy & transport guarantees:
 * - Zero cookies, zero localStorage, zero sessionStorage, zero fingerprinting APIs
 * - Client-side data minimization BEFORE transmission:
 *   - Transmits ONLY `origin + pathname` (strips all non-UTM query params and `#fragments`)
 *   - Extracts ONLY capped `utm_source`, `utm_medium`, `utm_campaign` (<= 64 code points)
 *   - Reduces external `document.referrer` to its bare `https?://` hostname only (drops paths/queries and self-referrals)
 * - Uses `fetch(..., { method: "POST", keepalive: true, mode: "cors", credentials: "omit", headers: { "Content-Type": "text/plain" } })`
 *   as primary transport so cookies are strictly omitted without CORS preflight, falling back to `navigator.sendBeacon`
 * - Supports modern `document.prerendering` (`prerenderingchange`) and legacy `visibilityState === "prerender"`
 * - Supports SPA navigation via `history.pushState` + `popstate`
 */
export const TRACKER_SCRIPT_JS =
  `(()=>{var w=window,d=document,h=w.history,l=w.location,n=w.navigator;` +
  `if(!d||!l||!/^https?:$/.test(l.protocol))return;` +
  `var s=d.currentScript||d.querySelector("script[data-site]"),k=s&&(s.getAttribute("data-site")||"").trim();if(!k)return;` +
  `var a=(s.getAttribute("data-api")||"").trim(),ep;` +
  `try{ep=a?new URL(a,l.href).href:new URL(s.src,l.href).origin+"/api/collect"}catch{return}` +
  `var last="",sent=0,wait=0,utms=["utm_source","utm_medium","utm_campaign"],` +
  `cap=(v,m)=>v?[...v.trim()].slice(0,m).join(""):"",` +
  `refH=sh=>{if(sent||!d.referrer)return"";try{var r=new URL(d.referrer),rh=r.hostname.toLowerCase();return/^https?:$/.test(r.protocol)&&rh&&rh!==sh?"https://"+rh:""}catch{return""}},` +
  `send=()=>{var u;try{u=new URL(l.href)}catch{return}` +
  `var p=cap(u.pathname||"/",256),q=u.searchParams,o={site:k,url:u.origin+p},cur=p;` +
  `for(var i=0;i<3;i++){var v=cap(q.get(utms[i]),64);cur+="|"+v;if(v)o[utms[i]]=v}` +
  `if(cur===last)return;var rf=refH(u.hostname.toLowerCase());if(rf)o.referrer=rf;last=cur;sent=1;` +
  `var b=JSON.stringify(o);` +
  `if(typeof w.fetch==="function"){try{var pr=w.fetch(ep,{method:"POST",body:b,keepalive:true,mode:"cors",credentials:"omit",headers:{"Content-Type":"text/plain"}});if(pr&&pr.catch)pr.catch(()=>{});return}catch{}}` +
  `if(n&&typeof n.sendBeacon==="function"){try{n.sendBeacon(ep,b)}catch{}}},` +
  `defer=(ev,ok)=>{if(wait)return;wait=1;var fn=()=>{if(!ok())return;wait=0;d.removeEventListener(ev,fn);send()};d.addEventListener(ev,fn)},` +
  `track=()=>{if(d.prerendering)return defer("prerenderingchange",()=>!d.prerendering);` +
  `if(d.visibilityState==="prerender")return defer("visibilitychange",()=>d.visibilityState!=="prerender");send()};` +
  `if(h&&typeof h.pushState==="function"){var orig=h.pushState;h.pushState=function(){var r=orig.apply(this,arguments);track();return r}}` +
  `w.addEventListener("popstate",track);track()})();\n`;
