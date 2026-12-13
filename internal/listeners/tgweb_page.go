package listeners

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
)

// newPageNonce returns a fresh CSP nonce per response (128 bits from crypto/rand).
func newPageNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// bridgePage is the generated bridge page.
type bridgePage struct {
	body []byte
	csp  string
}

// renderBridgePage generates the one-time carrier page for the Telegram client.
// It implements the WEB proxy v1 protocol (carrier: websocket):
//   - boundary 1: the native WebView (the TelegramWebProxy object, fragment #android=<nonce>,
//     the tproxy-android-init handshake message)
//   - boundary 2: the loopback parent (MessagePort, postMessage {t:'tproxy-init',v:1})
//   - POST api/v1/session with the bootstrap token (body = HELLO) -> WELCOME + session token
//   - WSS api/v1/ws (subprotocol tproxy-v1.<token>), frames OPEN/DATA/CLOSE/WINDOW/PONG
//
// The app sends already-MTProxy-transformed bytes; the page treats them
// as opaque frame batches.
func renderBridgePage(host, bootstrapToken string) bridgePage {
	pageNonce := newPageNonce()
	csp := strings.Join([]string{
		"default-src 'none'",
		"base-uri 'none'",
		"child-src 'none'",
		"connect-src 'self' wss://" + host,
		"font-src 'none'",
		"form-action 'none'",
		"frame-ancestors http://127.0.0.1:*",
		"frame-src 'none'",
		"img-src 'none'",
		"manifest-src 'none'",
		"media-src 'none'",
		"object-src 'none'",
		"script-src 'nonce-" + pageNonce + "'",
		"style-src 'none'",
		"worker-src 'none'",
		"sandbox allow-same-origin allow-scripts",
	}, "; ")

	body := strings.ReplaceAll(bridgeDocument, "__NONCE__", pageNonce)
	body = strings.ReplaceAll(body, "__BOOTSTRAP__", `"`+bootstrapToken+`"`)

	return bridgePage{body: []byte(body), csp: csp}
}

const bridgeDocument = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Connection</title>
</head>
<body>
<script nonce="__NONCE__">
(()=>{
'use strict';
const bootstrap=__BOOTSTRAP__;
const androidNonce=/^#android=([A-Za-z0-9_-]{43})$/.exec(location.hash)?.[1]||'';
history.replaceState(null,'',location.pathname);

let boundary=null;            // {post(value)} — нативный или MessagePort
let ws=null,sessionToken='';
const streams=new Map();      // id -> {pipe} (вторая сторона отдана приложению)

const post=(value)=>{ if(boundary) boundary.post(value); };
const status=(state)=>{ post({t:'status',state}); };

// --- кадры ---
function encodeFrame(typ,id,payload){
 const out=new Uint8Array(8+payload.length);
 out[0]=typ; out[1]=id>>16&255; out[2]=id>>8&255; out[3]=id&255;
 const l=payload.length;
 out[4]=l>>24&255; out[5]=l>>16&255; out[6]=l>>8&255; out[7]=l&255;
 out.set(payload,8); return out;
}
function parseFrames(buffer){
 const view=new DataView(buffer); const out=[]; let off=0;
 while(off<buffer.byteLength){
  if(buffer.byteLength-off<8) throw new Error('partial header');
  const typ=view.getUint8(off);
  const id=(view.getUint8(off+1)<<16|view.getUint8(off+2)<<8|view.getUint8(off+3))>>>0;
  const len=view.getUint32(off+4);
  off+=8;
  if(buffer.byteLength-off<len) throw new Error('partial payload');
  out.push({typ,id,payload:new Uint8Array(buffer,off,len)});
  off+=len;
 }
 if(!out.length) throw new Error('empty batch');
 return out;
}

// --- приложение -> relay ---
function handleFromApp(value){
 // value: либо партия кадров (ArrayBuffer/Uint8Array), либо управляющий объект
 if(value instanceof ArrayBuffer||ArrayBuffer.isView(value)){
  if(ws&&ws.readyState===WebSocket.OPEN) ws.send(value);
  return;
 }
 // строковые/объектные сообщения игнорируем
}

// --- relay -> приложение ---
function toApp(frames){
 for(const f of frames){
  if(f.typ===0x02){ post(f.payload.slice().buffer); }        // DATA -> сырые байты
  else if(f.typ===0x03){ /* CLOSE: приложение видит разрыв по каналу */ }
  // WINDOW/PING приходят партиями — обрабатываются ниже при необходимости
 }
}

async function start(){
 status('connecting');
 // 1. сессия
 const hello=new Uint8Array([0x10,0,0,0,0, 0,0,0, 0x01]); // HELLO, stream 0, payload 01
 let resp;
 try{
  resp=await fetch('api/v1/session',{method:'POST',credentials:'omit',cache:'no-store',
   mode:'same-origin',redirect:'error',referrerPolicy:'no-referrer',
   headers:{'Authorization':'Bearer '+bootstrap,'Content-Type':'application/octet-stream'},
   body:hello.buffer});
 }catch(e){ status('failed'); return; }
 if(resp.status!==200||resp.headers.get('X-Carrier-Mode')!=='websocket'){ status('failed'); return; }
 sessionToken=resp.headers.get('X-Session-Token');
 if(!sessionToken){ status('failed'); return; }

 // 2. websocket-носитель
 try{
  ws=new WebSocket('wss://'+location.host+'/api/v1/ws',['tproxy-v1.'+sessionToken]);
 }catch(e){ status('failed'); return; }
 ws.binaryType='arraybuffer';
 let opened=false;
 ws.onopen=()=>{ opened=true; status('connected'); };
 ws.onerror=()=>{ if(!opened) status('failed'); };
 ws.onclose=()=>{ if(opened){ status('reconnecting'); setTimeout(()=>location.reload(),1000); } };
 ws.onmessage=(ev)=>{
  if(!(ev.data instanceof ArrayBuffer)) return;
  try{ toApp(parseFrames(ev.data)); }catch(e){ /* некритично */ }
 };
}

// --- boundary: нативный WebView (TelegramWebProxy) ---
function activateAndroid(){
 boundary={post:(value)=>{ if(typeof value==='string') androidBridge.postMessage(value);
   else if(value instanceof ArrayBuffer||ArrayBuffer.isView(value)) androidBridge.postMessage(value);
   else androidBridge.postMessage(JSON.stringify(value)); }};
 androidBridge.onmessage=(event)=>{ handleFromApp(event.data); };
 androidBridge.postMessage(JSON.stringify({t:'tproxy-android-init',v:1,nonce:androidNonce}));
 start();
}

let androidBridge=null;
Object.defineProperty(window,'TelegramWebProxy',{
 configurable:false,
 set(v){ androidBridge=v; if(androidNonce) activateAndroid(); },
 get(){ return androidBridge; }
});

// --- boundary: loopback-родитель (MessagePort) ---
window.addEventListener('message',(event)=>{
 if(boundary||androidBridge) return;
 if(event.origin!=='https://'+location.host&&!/^http:\/\/127\.0\.0\.1:\d+$/.test(event.origin)) return;
 const data=event.data;
 if(!data||data.t!=='tproxy-init'||data.v!==1) return;
 const port=event.ports&&event.ports[0];
 if(!port) return;
 boundary={post:(value)=>{ port.postMessage(value); }};
 port.onmessage=(ev)=>{ handleFromApp(ev.data); };
 port.start();
 start();
});
})();
</script>
</body>
</html>`
