/**
 * The Devices section: pair computers or phones (Android Fingerprint / iPhone
 * Face ID / Mac Touch ID), sync your encrypted global library across machines,
 * and bio-auth once to unlock the rest of your trusted devices on LAN/Tailnet.
 *
 * Part of the page `hush ui` serves; ui-page.ts joins the parts. A String.raw
 * template like the rest: no backticks and no dollar-brace inside.
 */
export const DEVICES = String.raw`/* ---------------------------------------------------------------- devices */

let DEV=null;
let DEV_POLL=null;
let DEV_TTL=900;

function stopDevPoll(){
  if(DEV_POLL){clearTimeout(DEV_POLL);DEV_POLL=null}
}

async function loadDevices(quiet){
  try{
    const prev=DEV;
    DEV=await api("/api/devices");
    if(prev&&prev.pairing&&prev.pairing.active){
      const addedComp=DEV.computers.length-prev.computers.length;
      const addedPass=DEV.passkeys.length-prev.passkeys.length;
      if(addedComp>0){toast("computer paired and synced");refresh()}
      else if(addedPass>0){toast("phone or passkey paired")}
    }
    if(route()==="devices"&&!document.querySelector("dialog[open]"))render();
    else renderShell();
  }catch(e){
    if(!quiet)DEV={error:e.message||"could not load devices",self:{name:"this device",scope:"lan",biometryAvailable:false,biometryLabel:"biometry",serving:false},computers:[],passkeys:[],unlock:null,pairing:null};
  }
}

function scheduleDevPoll(){
  stopDevPoll();
  if(route()!=="devices")return;
  if(!DEV||!(DEV.pairing&&DEV.pairing.active))return;
  DEV_POLL=setTimeout(async function(){
    await loadDevices(true);
    scheduleDevPoll();
  },2500);
}

function joinMeshDialog(){
  const code=h("textarea",{class:"input mono",rows:"3",placeholder:"hushdev1:…",autocomplete:"off",spellcheck:"false"});
  const name=h("input",{class:"input",placeholder:(DEV&&DEV.self&&DEV.self.name)||"My laptop",value:(DEV&&DEV.self&&DEV.self.name)||""});
  dialog({
    title:"Join trusted devices",
    lead:"Paste the pairing code from your other computer (hush ui → Devices → Add device, or hush devices pair). You will approve the join on that screen.",
    submit:"Join & sync",
    body:[
      field("Pairing code",code,"Works over your local Wi-Fi (LAN) or Tailnet — never over the public Internet."),
      field("Name for this computer",name,"Shown on your other devices and in the global library."),
    ],
    onSubmit:async function(){
      const raw=code.value.trim();
      if(!raw){toast("paste a pairing code first",{error:true});code.focus();return false}
      const r=await api("/api/devices",{action:"join",code:raw,name:name.value.trim()});
      DEV=r;
      if(r.state)await refresh(r.state);
      else render();
      const j=r.joined||{};
      toast("joined "+(j.hostName||"device")+(j.addedKeys?" · synced "+plural(j.addedKeys,"key"):""));
    },
  });
}

async function startDevicePairing(btn){
  if(btn)btn.disabled=true;
  try{
    DEV=await api("/api/devices",{action:"pair-start"});
    render();
    scheduleDevPoll();
    toast("pairing open for 5 minutes");
  }finally{if(btn&&btn.isConnected)btn.disabled=false}
}

async function stopDevicePairing(){
  stopDevPoll();
  DEV=await api("/api/devices",{action:"pair-stop"});
  render();
  toast("pairing closed");
}

async function unlockAllDevices(btn){
  if(btn)btn.disabled=true;
  try{
    const r=await api("/api/devices",{action:"unlock",ttlSeconds:DEV_TTL});
    DEV=r;
    render();
    const sent=r.notified&&r.notified.length?" · unlocked "+r.notified.join(", "):"";
    toast("devices unlocked for "+Math.round(DEV_TTL/60)+"m"+sent);
  }finally{if(btn&&btn.isConnected)btn.disabled=false}
}

async function lockAllDevices(btn){
  if(btn)btn.disabled=true;
  try{
    const r=await api("/api/devices",{action:"lock"});
    DEV=r;
    render();
    toast("locked"+(r.notified&&r.notified.length?" across "+r.notified.join(", "):""));
  }finally{if(btn&&btn.isConnected)btn.disabled=false}
}

async function syncDevicesNow(target,btn){
  if(btn)btn.disabled=true;
  try{
    const r=await api("/api/devices",target?{action:"sync",device:target}:{action:"sync"});
    DEV=r;
    if(r.state)await refresh(r.state);
    else render();
    const sy=r.sync||{synced:[],errors:[],details:[],addedKeys:0,updatedKeys:0};
    if(sy.synced.length){
      const d0=(sy.details&&sy.details[0])||null;
      const via=d0&&d0.via?" via "+(d0.via==="tailnet"?"Tailnet":d0.via==="lan"?"LAN":d0.via==="tunnel"?"Tunnel":"Overlay"):"";
      const diff=(sy.addedKeys||sy.updatedKeys)?" ("+sy.addedKeys+" added, "+sy.updatedKeys+" updated)":" (already up to date)";
      toast("synced "+sy.synced.join(", ")+via+diff);
    }else if(sy.errors&&sy.errors.length){
      toast("could not reach "+sy.errors[0].device+": "+sy.errors[0].error,{error:true});
    }else if(sy.details&&sy.details.length&&sy.details[0].nextStep){
      toast(sy.details[0].nextStep);
    }else{
      toast("no reachable peers — make sure your other computer is awake and running hush");
    }
  }finally{if(btn&&btn.isConnected)btn.disabled=false}
}

function removeDeviceConfirm(item,kind){
  const isComp=kind==="computer";
  confirmDialog(
    "Remove "+item.name+"?",
    isComp
      ?"This revokes "+item.name+" from your trusted devices, re-keys your global library vault, and locks any active cross-device session."
      :"This passkey will no longer be able to approve or unlock your devices.",
    "Remove",
    async function(){
      const r=await api("/api/devices",{action:"remove",id:item.id,kind:kind});
      DEV=r;
      if(r.state)await refresh(r.state);
      else render();
      const rem=r.removed||{};
      toast("removed "+item.name+(rem.reEncrypted?" · re-sealed "+plural(rem.reEncrypted,"secret"):""));
    },
  );
}

function renderPairingCard(p){
  const minsLeft=Math.max(1,Math.ceil((p.expiresAt-Date.now())/60000));
  const compCol=h("div",{class:"devcol"},
    h("h3",{text:"Add another computer"}),
    h("p",{class:"muted",text:"Run this on your other Mac, Windows, or Linux machine — or copy the code and click Join with code in its hush ui."}),
    copyCmd(p.computerCommand),
    h("div",{class:"row",style:"gap:8px;margin-top:8px;align-items:center"},
      h("button",{type:"button",class:"btn sm",onclick:function(){copyText(p.computerCode,"pairing code")}},icon("copy"),"Copy raw code"),
      h("span",{class:"muted",style:"font-size:12px",text:"Authenticated with HMAC + Ed25519; you approve here before keys sync."})));

  const phoneCol=h("div",{class:"devcol"},
    h("h3",{text:"Add a phone or passkey"}),
    h("p",{class:"muted",text:"Scan with the Hush Android app (instant fingerprint popup on Wi-Fi or Tailscale), or open in Safari/Chrome for iPhone Face ID / Mac Touch ID."}),
    p.phoneNeedsHttps
      ?h("div",{class:"banner warn",style:"margin:6px 0 8px"},icon("alert"),
        h("span",{text:"Tailscale HTTPS is off — the Hush Android app still pairs over Wi-Fi LAN directly from this QR code. For browser passkeys, enable HTTPS in Tailscale DNS."}))
      :null,
    h("div",{class:"qrwrap"},
      h("img",{src:p.phoneQrDataUri,alt:"QR code to pair a phone passkey",class:"qrimg"}),
      h("div",{class:"qrside"},
        copyCmd(p.phoneUrl),
        h("p",{class:"muted",style:"font-size:12px;margin:8px 0 0",text:"This page refreshes automatically once your phone finishes biometric registration."}))));

  return h("section",{class:"card pad devpair-card","aria-label":"Pairing"},
    h("div",{class:"sechead",style:"margin:0 0 12px"},
      h("div",null,
        h("h2",{text:"Pairing open"}),
        h("p",{text:"Single-use · expires in about "+minsLeft+"m · restricted to your local network or Tailnet."})),
      h("button",{type:"button",class:"btn sm",onclick:stopDevicePairing},icon("x"),"Close pairing")),
    h("div",{class:"devpair"},compCol,phoneCol));
}

function renderDevices(page){
  const addBtn=h("button",{type:"button",class:"btn primary",onclick:function(ev){startDevicePairing(ev.currentTarget)}},icon("plus"),"Add device");
  const joinBtn=h("button",{type:"button",class:"btn",onclick:joinMeshDialog},icon("devices"),"Join with code…");
  page.append(h("header",{class:"head"},
    h("div",null,
      h("h1",null,"Devices"),
      h("p",{text:"Bio-auth once on one trusted device to unlock the rest on the same Wi-Fi or Tailnet, and keep your global keys synced — end-to-end encrypted."})),
    h("div",{class:"actions"},joinBtn,addBtn)));

  if(!DEV){
    page.append(h("div",{class:"card pad"},h("p",{class:"muted",style:"margin:0",text:"Checking trusted devices…"})));
    loadDevices(false);
    return;
  }

  const self=DEV.self||{name:"this device",scope:"lan",biometryAvailable:false,biometryLabel:"biometry"};
  const un=DEV.unlock;
  const netDesc=self.tailnetDns
    ?(self.tailnetOnly?"Tailnet only · ":"Tailnet + LAN/overlay · ")+self.tailnetDns+(self.tailnetIp?" ("+self.tailnetIp+")":"")+(self.lanIp&&!self.tailnetOnly?" · "+self.lanIp:"")+(self.tunnelUrl?" · "+self.tunnelUrl:"")
    :self.lanIp
      ?"LAN / overlay · "+self.lanIp+(self.tunnelUrl?" · "+self.tunnelUrl:"")
      :(self.tunnelUrl?"Tunnel · "+self.tunnelUrl:"Local only (connect to Wi-Fi, Tailscale, ZeroTier, or a tunnel to sync)");
  const bioDesc=self.biometryAvailable
    ?self.biometryLabel+" ready"
    :(DEV.passkeys&&DEV.passkeys.length?"Unlock via paired phone passkey":"No local fingerprint reader — pair a phone passkey or unlock from another Mac");

  const ttlSel=h("select",{class:"input sm",style:"width:auto","aria-label":"Unlock duration"},
    h("option",{value:"900"},"15 min"),
    h("option",{value:"1800"},"30 min"),
    h("option",{value:"3600"},"1 hour"));
  ttlSel.value=String(DEV_TTL);
  ttlSel.onchange=function(){DEV_TTL=Number(ttlSel.value)};

  const syncBtn=DEV.computers&&DEV.computers.length
    ?h("button",{type:"button",class:"btn sm",onclick:function(ev){syncDevicesNow(null,ev.currentTarget)}},icon("sync"),"Sync keys")
    :null;

  const statusControls=un
    ?h("div",{class:"row",style:"gap:8px;align-items:center"},
      syncBtn,
      h("button",{type:"button",class:"btn sm danger",onclick:function(ev){lockAllDevices(ev.currentTarget)}},icon("lock"),"Lock all"))
    :h("div",{class:"row",style:"gap:8px;align-items:center"},
      syncBtn,
      ttlSel,
      h("button",{type:"button",class:"btn primary sm",onclick:function(ev){unlockAllDevices(ev.currentTarget)}},icon("unlock"),"Unlock devices"));

  const minsRem=un?Math.max(1,Math.ceil(un.remainingMs/60000)):0;
  page.append(h("section",{class:"card pad devhero"+(un?" unlocked":""),"aria-label":"Unlock status"},
    h("div",{class:"sechead",style:"margin:0;align-items:center"},
      h("div",null,
        h("div",{class:"row",style:"gap:8px;align-items:center;margin-bottom:4px"},
          h("span",{class:"badge"+(un?" ok":""),text:un?"Unlocked":"Locked"}),
          h("b",{text:un?"Unlocked via "+un.by+" · "+minsRem+"m left":"This device: "+self.name})),
        h("p",{class:"lead",style:"margin:0",text:un
          ?"Trusted devices on your "+un.scope+" can run commands and API calls using this biometric session ("+un.via+"). Plaintext reveals still ask."
          :netDesc+" · "+bioDesc})),
      statusControls)));

  if(DEV.pairing&&DEV.pairing.active){
    page.append(renderPairingCard(DEV.pairing));
    scheduleDevPoll();
  }else{
    stopDevPoll();
  }

  // Actionable guidance banner whenever anything needs attention (so nobody wonders what to do next)
  const tips=DEV.guidance||[];
  if(tips.length&&((DEV.computers&&DEV.computers.length)||(DEV.passkeys&&DEV.passkeys.length))){
    page.append(h("div",{class:"banner warn",style:"margin-top:12px;align-items:flex-start"},icon("alert"),
      h("div",null,
        h("b",{text:"What to do next"}),
        ...tips.map(function(t){return h("div",{style:"margin-top:4px",text:t})}))));
  }

  // Trusted computers list
  const comps=DEV.computers||[];
  const compList=h("div",{class:"card list"});
  if(!comps.length){
    compList.append(h("div",{class:"empty"},
      h("h3",null,"No other computers yet"),
      h("p",{text:"Click Add device on one computer, then Join with code on the other. Your encrypted global library syncs automatically — private keys never leave their device."})));
  }else{
    comps.forEach(function(d){
      const live=d.live||null;
      const state=live?live.state:null;
      const viaText=live&&live.via?(live.via==="tailnet"?"Tailnet":live.via==="lan"?"LAN":live.via==="tunnel"?"Tunnel":"Overlay"):(d.scope==="tailnet"?"Tailnet":d.scope==="tunnel"?"Tunnel":"LAN");
      const statusBadge=state==="synced"
        ?h("span",{class:"badge ok",text:"In sync"})
        :state==="out-of-sync"
          ?h("span",{class:"badge warn",text:"Out of sync"})
          :state==="needs-url"
            ?h("span",{class:"badge warn",text:"Needs setup"})
            :state==="offline"
              ?h("span",{class:"badge",text:"Offline"})
              :null;
      const detailParts=[];
      if(state==="synced"){
        if(live.remoteKeyCount!==undefined)detailParts.push(plural(live.remoteKeyCount,"key"));
        detailParts.push("via "+viaText);
        if(live.latencyMs)detailParts.push(live.latencyMs+"ms");
        if(d.lastSync)detailParts.push("synced "+ago(d.lastSync));
      }else if(state==="out-of-sync"){
        if(live.reason)detailParts.push(live.reason);
        detailParts.push("via "+viaText);
      }else if(live&&live.reason){
        detailParts.push(live.reason);
      }else{
        detailParts.push(d.url||"(no address yet)");
        if(d.lastSync)detailParts.push("synced "+ago(d.lastSync));
      }
      const nextHint=live&&live.nextStep&&state!=="synced"
        ?h("div",{class:"d",style:"margin-top:4px;color:var(--fg-muted)",text:"→ "+live.nextStep})
        :null;
      compList.append(h("div",{class:"li"},
        icon("devices"),
        h("div",{class:"body"},
          h("div",{class:"t"},h("span",{text:d.name})," ",statusBadge," ",h("span",{class:"badge",text:viaText})),
          h("div",{class:"d mono",text:detailParts.join(" · ")}),
          nextHint),
        d.url?h("button",{type:"button",class:"btn sm"+(state==="out-of-sync"?" primary":""),onclick:function(ev){syncDevicesNow(d.name,ev.currentTarget)}},icon("sync"),state==="out-of-sync"?"Sync now":"Sync"):null,
        h("button",{type:"button",class:"btn sm ghost",onclick:function(){removeDeviceConfirm(d,"computer")}},"Remove")));
    });
  }
  page.append(h("section",{class:"section"},
    h("div",{class:"sechead"},h("div",null,
      h("h2",null,"Trusted computers"),
      h("p",{text:"Added computers share your encrypted global library vault and honor biometric unlocks over your "+self.scope+"."}))),
    compList));

  // Paired phones & passkeys list
  const pks=DEV.passkeys||[];
  const pkList=h("div",{class:"card list"});
  if(!pks.length){
    pkList.append(h("div",{class:"empty"},
      h("h3",null,"No phones or passkeys paired"),
      h("p",{text:"Click Add device to scan a QR code with your Android phone (Fingerprint), iPhone (Face ID), or another Mac (Touch ID)."})));
  }else{
    pks.forEach(function(p){
      const badgeText=p.kind==="native-android"?"Android app":p.kind==="native-ios"?"iOS app":"Passkey";
      pkList.append(h("div",{class:"li"},
        icon("lock"),
        h("div",{class:"body"},
          h("div",{class:"t"},h("span",{text:p.name})," ",h("span",{class:"badge ok",text:badgeText})),
          h("div",{class:"d mono",text:p.origin+" · paired "+ago(p.pairedAt)})),
        h("button",{type:"button",class:"btn sm ghost",onclick:function(){removeDeviceConfirm(p,"passkey")}},"Remove")));
    });
  }
  page.append(h("section",{class:"section"},
    h("div",{class:"sechead"},h("div",null,
      h("h2",null,"Phones & passkeys"),
      h("p",{text:"Biometric WebAuthn authenticators (Android Fingerprint, iPhone Face ID, Mac Touch ID) that can unlock your devices or approve prompts."}))),
    pkList));

  // Security & phone push alert settings card
  const remoteCb=h("input",{type:"checkbox",checked:Boolean(self.requireRemoteUnlock),"aria-label":"Require remote device or phone passkey to unlock"});
  remoteCb.onchange=async function(){
    try{
      DEV=await api("/api/devices",{action:"settings",requireRemoteUnlock:remoteCb.checked});
      render();
      toast(remoteCb.checked?"strict remote unlock enabled":"strict remote unlock disabled");
    }catch(e){remoteCb.checked=!remoteCb.checked}
  };
  const notifyIn=h("input",{class:"input mono",placeholder:"https://ntfy.sh/your-private-topic",value:self.notifyUrl||"",autocomplete:"off",spellcheck:"false",style:"flex:1;min-width:200px"});
  const notifyForm=h("form",{class:"row",style:"gap:8px;align-items:center;margin-top:8px"},
    notifyIn,
    h("button",{type:"submit",class:"btn sm"},"Save alert URL"),
    self.notifyUrl?h("button",{type:"button",class:"btn sm ghost",onclick:async function(){
      DEV=await api("/api/devices",{action:"notify",notifyUrl:""});
      render();toast("push alert URL cleared");
    }},"Clear"):null);
  notifyForm.onsubmit=async function(ev){
    ev.preventDefault();
    DEV=await api("/api/devices",{action:"notify",notifyUrl:notifyIn.value.trim()});
    render();toast(notifyIn.value.trim()?"push alert URL saved":"push alert URL cleared");
  };
  const secCard=h("div",{class:"card list"},
    h("label",{class:"li",style:"cursor:pointer"},
      h("div",{class:"body"},
        h("div",{class:"t"},"Require remote device or phone passkey to unlock"),
        h("div",{class:"d",text:"Recommended on a headless box or Mac mini without Touch ID: refuses local self-signed unlock grants and only trusts your Touch ID Mac or WebAuthn passkeys."})),
      h("span",{class:"switch"},remoteCb,h("i"))),
    h("div",{class:"li",style:"align-items:flex-start"},
      h("div",{class:"body"},
        h("div",{class:"t"},"Phone push alerts (optional)"),
        h("div",{class:"d",text:"Buzzes your Android or iPhone (via ntfy.sh or any HTTPS webhook) when an approval prompt is waiting. Sends only the verification code — never secret values."}),
        notifyForm)));
  page.append(h("section",{class:"section"},
    h("div",{class:"sechead"},h("div",null,
      h("h2",null,"Mesh hardening & phone alerts"),
      h("p",{text:"Tailnet-only binding keeps your mesh invisible on public Wi-Fi; E2E X25519 envelopes hide even key names on LAN."}))),
    secCard));

  // Background service tip
  page.append(h("section",{class:"card pad",style:"margin-top:16px"},
    h("div",{class:"sechead",style:"margin:0"},
      h("div",null,
        h("h3",{text:"Keep syncing in the background"}),
        h("p",{class:"lead",text:"When hush ui is closed, run the lightweight LAN/Tailnet listener in the background so your other devices can always sync and pick up unlocks."})),
      copyCmd("hush devices serve --install"))));
}
`;
