"use strict";
const $ = s => document.querySelector(s);
const android = !!window.AndroidBay;
const esc = v => String(v ?? "").replace(/[&<>"']/g, c =>
    ({"&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;"})[c]);
const icon = name => `<svg class="ic" aria-hidden="true"><use href="#${name}"/></svg>`;
const button = (op, label, glyph, type="secondary", id="") =>
    `<button type="button" class="${type}" data-do="${op}" data-id="${esc(id)}">${glyph?icon(glyph):""}${label}</button>`;
const square = (op, title, glyph, id="") =>
    `<button type="button" class="square" aria-label="${title}" title="${title}" data-do="${op}" data-id="${esc(id)}">${icon(glyph)}</button>`;
const actionRow = (...items) => `<div class="actions">${items.join("")}</div>`;
const createJoin = () => actionRow(button("create","Создать сеть","plus","primary"), button("join","Войти по коду","enter"));
const address = ip => button("copy",esc(ip)+icon("copy"),null,"address",ip);
const modal = $("#modal");
let state, selected, lastHero, lastDetail, ticker, hideToast, previousFocus;
let busy=false, testingIP="";
const current = () => state.networks.find(n=>n.id===selected);
const modeNames = {standard:"WireGuard",backup:"Резервный UDP"};
const accessNames = {busy:"Применяем правило…",full:"Все протоколы IPv4",ping:"Только ping",system:"Правила Windows",error:"Правило не применилось"};
const modes = {
    regular:["Постоянный","Объявлять адреса каждые 30 секунд. Сервер остаётся подключённым."],
    economy:["Экономный","Когда все участники на связи, отправлять адреса раз в 5 минут. Новые участники по-прежнему видны."],
    autonomous:["Автономный","После 8 секунд устойчивой связи со всеми участниками отключаться от сервера. При потере связи поиск возобновится."]
};
const signalNames = {paused:"На паузе",ready:"Доступен",connecting:"Подключение…",failed:"Нет связи",manual:"Ручной обмен"};

async function call(op, args={}) {
    const raw=JSON.stringify({op,...args});
    const reply=JSON.parse(android ? await AndroidBay.request(raw) : await window.bayCall("__SESSION__",raw));
    if (reply.error) throw Error(reply.error);
    return reply;
}
function toast(text) {
    clearTimeout(hideToast);
    const el=$("#toast");
    el.textContent=text;
    el.hidden=false;
    hideToast=setTimeout(()=>el.hidden=true,4000);
}
function showError(e) {
    const msg=e.message || "Не удалось выполнить действие";
    if (!modal.hidden) {
        const el=$("#modal .error");
        el.textContent=msg;
        el.hidden=false;
        el.scrollIntoView({block:"nearest"});
    } else toast(msg);
}
function panel(title, body, op) {
    $("#toast").hidden=true;
    if (modal.hidden) previousFocus=document.activeElement;
    modal.hidden=false;
    document.body.classList.add("locked");
    $("#app").inert=true;
    const dialog=$("#modal section");
    dialog.innerHTML=`<div class="panelTitle"><h2 id="title">${title}</h2>${square("close","Закрыть","close")}</div>
        ${op?`<form data-op="${op}">${body}</form>`:body}<p class="error" role="alert" hidden></p>`;
    dialog.scrollTop=0;
    if (!android) (dialog.querySelector("input:not(:disabled),textarea:not(:disabled),select:not(:disabled)")||dialog.querySelector("button")).focus({preventScroll:true});
}
function closePanel(){
    if(modal.hidden) return false;
    modal.hidden=true;
    $("#app").inert=false;
    $("#modal section").replaceChildren();
    document.body.classList.remove("locked");
    previousFocus?.focus({preventScroll:true});
    return true;
}
window.closePanel=closePanel;
modal.addEventListener("click",e=>{if(e.target===modal)closePanel()});
document.addEventListener("keydown",e=>{
    if(e.key==="Escape")closePanel();
    if(e.key==="Tab"&&!modal.hidden){
        const all=[...modal.querySelectorAll("input,textarea,select,button,summary")].filter(x=>!x.disabled&&x.offsetWidth);
        if(e.shiftKey&&document.activeElement===all[0]){e.preventDefault();all.at(-1).focus()}
        else if(!e.shiftKey&&document.activeElement===all.at(-1)){e.preventDefault();all[0].focus()}
    }
});
async function copy(text) {
    if(android) await call("copy",{value:text});
    else {
        const temp=document.createElement("textarea");
        temp.value=text;
        temp.style.cssText="position:fixed;opacity:0;left:0;top:0";
        (modal.hidden?document.body:$("#modal section")).append(temp);
        temp.select();
        const ok=document.execCommand("copy");
        temp.remove();
        if(!ok)throw Error("Выделите текст и скопируйте его вручную");
    }
    toast("Скопировано");
}
function profile(){
    return `<div class="device"><div class="badge">${icon(android?"android":"windows")}</div>
    <div><small>Ваше устройство</small><strong>${esc(state.settings.name)}</strong></div>
    ${button("settings","<span>Изменить</span>","edit","quiet")}</div>`;
}
function diagnostics(st){
    const ext=st.external||[], backup=st.backupExternal||[];
    const hints=[];
    if(st.warning) hints.push(esc(st.warning));
    if(st.accessError) hints.push(esc(st.accessError));
    if(st.signal==="failed") hints.push("Сервер знакомства не отвечает. Повторяем подключение. Можно обменяться адресами вручную.");
    if(st.signal==="manual") hints.push("Автопоиск выключен. Обменяйтесь адресами в разделе «Диагностика».");
    if(st.resolved&&state.settings.stun&&!ext.length&&!backup.length&&!state.settings.manual)
        hints.push("Нет ответа STUN. Доступны локальные адреса. Проверьте UDP и настройки серверов.");
    if(ext.length>1||backup.length>1) hints.push("STUN видит разные адреса или порты. При симметричном NAT прямой канал может не открыться.");
    if(st.peers.some(p=>p.legacy)) hints.push("Участник со старой версией. Обновите оба приложения для проверки канала и резервного UDP.");
    if(st.peers.some(p=>!p.path&&!p.legacy)) hints.push("Нет общего режима UDP. Выберите «Авто» у обоих участников.");
    if(st.peers.some(p=>!p.online&&p.path&&!p.legacy&&p.age>25)) hints.push("Нет ответа через туннель. Проверьте UDP, часы и настройки NAT у обоих участников. Попробуйте выбрать «Резервный UDP» с обеих сторон.");
    return hints;
}
function channel(p) {
    if(p.legacy)return "Старая версия";
    if(!p.path)return "Режимы не совпадают";
    if(p.checking)return "Проверка…";
    if(p.online)return `В сети · ${p.rtt} мс · ${modeNames[p.path]}`;
    return (p.age>=20?"Нет ответа":"Подключение")+" · "+modeNames[p.path];
}
function participants(st){
    const total=st.peers.filter(p=>p.online).length+1;
    function row(p,me){
        const status=me?"Это устройство":channel(p);
        return `<div class="peer"><div class="badge">${icon(p.os==="android"?"android":"windows")}</div>
            <div><strong>${esc(p.name)}</strong><small class="${me?"":p.online?"good":"warn"}">${status}</small></div>
            ${address(p.ip)}</div>`;
    }
    return `<div class="sectionTitle"><h2>Устройства <span>${total} / 32</span></h2>
        ${button("diagnostics","Диагностика","pulse","link")}</div>`+
        row({os:state.os,name:state.settings.name,ip:st.ip},true)+st.peers.map(p=>row(p,false)).join("")+
        (!st.peers.length?`<p class="hint">Пригласите друзей по коду. Здесь появятся их IP и задержка связи.</p>`:"")+
        (st.signal==="paused"?'<p class="hint">Сервер знакомства на паузе. Чтобы добавить друга, нажмите «Пригласить» → «Найти участников».</p>':"")+
        diagnostics(st).map(h=>`<p class="hint warn">${h}</p>`).join("");
}

function render(result){
    state=result;
    if(state.active)selected=state.active;
    if(!current())selected=state.networks[0]?.id;
    const net=current(), st=state.status;
    $("#app").classList.toggle("saved",!!net);
    $("#switch").hidden=!net;
    $("#switch").title="Мои сети";
    let hero,detail;
    if(!net){
        hero=`<h1>Одна сеть<br><span>для своих</span></h1>
            <p>Объедините компьютеры и телефоны в локальную сеть из разных домов.</p>${createJoin()}`;
        detail=profile();
    }else{
        const online=st?.peers.some(p=>p.online);
        const label=state.pending?"Подключение…":st?(online?"В сети":"Туннель включён"):"Не подключено";
        hero=`<div class="label ${st?"good":state.pending?"warn":""}">${label}</div>
            <h1>${esc(net.name)}</h1>${st?address(st.ip):""}`+
          actionRow(state.active ? button("stop",state.pending?"Отменить":"Отключить","power","secondary"):
            button("connect","Подключиться","power","primary"),button("invite","Пригласить","invite",state.active?"primary":"secondary"));
        detail=st?participants(st):profile();
        if(!st&&!android&&(!state.settings.access||state.settings.access==="full"))
            detail+='<p class="hint">При подключении участникам будут доступны службы на виртуальном IP этого ПК. Ограничить доступ можно в настройках.</p>';
    }
    if(hero!==lastHero){$("#intro").innerHTML=`<div>${hero}</div>`;lastHero=hero}
    if(detail!==lastDetail){$("#detail").innerHTML=detail;lastDetail=detail}
    if(state.alert)toast(state.alert);
    if(!state.active&&$("#diagnostic"))closePanel();
    if(st&&$("#diagnostic")){
        const html=info(st);
        if($("#diagnostic").dataset.view!==html){
            $("#diagnostic").innerHTML=html;
            $("#diagnostic").dataset.view=html;
        }
    }
    updateDiscovery(st);
    if(testingIP){
        const p=st?.peers.find(item=>item.ip===testingIP);
        if(!p)testingIP="";
        else if(!p.checking){
            testingIP="";
            toast(p.online&&!p.checkFailed?`Ответ от ${p.name} · ${p.rtt} мс`:"Нет ответа через туннель");
        }
    }
}
const submit = label => `<button class="primary" type="submit">${label}${icon("arrow")}</button>`;
function modePicker(live=false){
    const mode=state.settings.mode||"regular";
    const options=Object.entries(modes).map(([value,[name]])=>
        `<option value="${value}" ${mode===value?"selected":""}>${name}</option>`).join("");
    return `<label id="modeField" ${state.settings.broker?"":"hidden"}>Режим сервера знакомства
        <select name="mode" ${live?'id="liveMode"':""}>${options}</select>
        <small id="modeHelp">${modes[mode][1]}</small></label>`;
}
function searchControl(){
    return `<div id="searchControl" ${state.settings.mode==="autonomous"?"":"hidden"}>
        <p>Чтобы добавить друга, включите поиск на каждом устройстве, где сервер на паузе.</p>
        ${button("search","Найти участников","pulse","secondary wide")}
        </div>`;
}
function updateDiscovery(st){
    if(!st)return;
    const mode=state.settings.mode||"regular";
    const live=$("#liveMode");
    if(live){
        if(live.value!==mode)live.value=mode;
        $("#modeHelp").textContent=modes[mode][1];
        const status=$("#brokerStatus");
        status.textContent=signalNames[st.signal];
        status.className=st.signal==="ready"?"good":st.signal==="failed"?"warn":"";
        $("#schedule").textContent=st.signal==="paused"?"Туннель работает напрямую.":st.signal!=="ready"?"":st.publishSeconds===300?"Объявления каждые 5 минут":"Объявления каждые 30 секунд";
    }
    const control=$("#searchControl");
    if(!control)return;
    control.hidden=mode!=="autonomous"||!state.settings.broker;
    const btn=control.querySelector("button");
    btn.disabled=st.searchSeconds>0;
    btn.textContent=btn.disabled?`Поиск · ${st.searchSeconds} с`:"Найти участников";
}
function brokerPanel(st){
    if(st.signal==="manual")return "";
    return `<div class="box broker">
        <div class="brokerHead"><strong>Сервер знакомства</strong><b id="brokerStatus"></b></div>
        <small id="schedule"></small>
        ${modePicker(true)}${searchControl()}
    </div>`;
}
function settings(){
    const s=state.settings;
    panel("Настройки",`${state.active?"<p>Режим сервера знакомства можно менять в «Диагностике». Для остальных настроек отключитесь от сети.</p>":""}
        <fieldset ${state.active?"disabled":""} style="padding:0;border:0;margin:0;min-width:0">
        <label>Имя устройства<input name="name" required maxlength="32" value="${esc(s.name)}"></label>
        <label>Режим подключения<select name="transport">
        <option value="auto">Авто · с резервным каналом</option>
        <option value="standard" ${s.transport==="standard"?"selected":""}>Только WireGuard</option>
        <option value="backup" ${s.transport==="backup"?"selected":""}>Только резервный UDP</option></select>
        <small>В режиме «Авто» у каждого участника свой выбор канала. При потере ответа приложение попробует отдельный UDP-порт с дополнительным шифрованием. Для работы резерва обновите оба устройства.</small></label>
        ${android?"":`<label>Входящие подключения в Windows<select name="access">
        <option value="full">Все протоколы IPv4</option>
        <option value="ping" ${s.access==="ping"?"selected":""}>Разрешить только ping</option>
        <option value="system" ${s.access==="system"?"selected":""}>Оставить правила Windows</option></select>
        <small>По умолчанию участникам доступны все службы на виртуальном IP этого ПК. Правило действует только на адаптере PirateBay. Остальные правила Windows сохраняются.</small></label>`}
        <label>STUN-серверы<textarea name="stun" rows="3" spellcheck="false" placeholder="stun.example.org:3478">${esc(s.stun)}</textarea>
        <small>До четырёх серверов, каждый с новой строки. Оставьте поле пустым, чтобы отключить STUN.</small></label>
        <label>Сервер знакомства · MQTT с TLS<input name="broker" value="${esc(s.broker)}" placeholder="broker.emqx.io:8883" spellcheck="false">
        <small>У всех участников должен быть один сервер. Пустое поле включает ручной обмен адресами.</small></label>
        ${modePicker()}
        <details ${s.port||s.manual?"open":""}><summary>UDP-порт и внешний адрес</summary>
        <label>Локальный UDP-порт<input type="number" name="port" min="0" max="65535" value="${s.port}" inputmode="numeric"><small>0 — свободный порт. В режиме «Авто» резервный порт выбирается отдельно.</small></label>
        <label>Внешний IPv4 и порт<input name="manual" value="${esc(s.manual)}" placeholder="203.0.113.5:52100">
        <small>Дополнительный адрес для подключения, если вы настроили проброс UDP-порта на роутере.</small></label></details>
        ${state.active?"":actionRow(button("defaults","По умолчанию"),submit("Сохранить"))}</fieldset>`,"save");
}
function info(st){
    const line=(k,v)=>`<div class="row"><small>${k}</small><strong>${esc(v)}</strong></div>`;
    const mapping=items=>items?.join(", ")||(state.settings.stun?(st.resolved?"Нет ответа":"Запрос…"):"Выключен");
    const access=st.access?`<div class="box access">
        <strong>Входящие · ${accessNames[st.access]}</strong>
        <p>${st.access==="full"?"Участникам доступны ping, игры и другие службы на виртуальном IP этого ПК.":"Временное разрешение действует только для участников этой сети на интерфейсе PirateBay."} Настройку для следующих подключений можно изменить после отключения.</p>
        ${st.access==="busy"?"":st.access==="full"?
          button("access","Убрать разрешение до отключения",null,"secondary wide","system"):
          button("access","Разрешить всё до отключения","shield","secondary wide","full")}
        </div>`:"";
    const peers=st.peers.map(p=>`<div class="row probe">
        <div><b>${esc(p.name)}</b><small class="${p.online?"good":"warn"}">${channel(p)}</small>
        ${p.lastReply>=0?`<small>Ответ ${p.lastReply} с назад</small>`:""}</div>
        ${p.legacy||!p.path?"":button("check","Проверить","pulse","link",p.ip)}
        </div>`).join("");
    const bytes=n=>n>1048576?(n/1048576).toFixed(1)+" МБ":(n/1024).toFixed(1)+" КБ";
    return (peers?"<p>Задержка измеряется внутри зашифрованного туннеля независимо от системного ping.</p>"+peers:"")+access+
        "<h3>Локальная сеть</h3>"+
        line("Ping · запросы / ответы",(st.echoRequests||0)+" / "+(st.echoReplies||0))+
        line("Копии UDP-объявлений",st.broadcasts||0)+
        (st.echoRequests>0 && !st.echoReplies?'<p class="hint warn">Запрос дошёл до устройства. Система ещё не ответила. Проверьте правила безопасности и маршрут до виртуального IP отправителя.</p>':"")+
        "<h3>Подключение</h3>"+
        (st.port?line("WireGuard · порт",st.port+" UDP")+line("Адрес STUN",mapping(st.external)):"")+
        (st.backupPort?line("Резервный порт",st.backupPort+" UDP")+line("Резервный STUN",mapping(st.backupExternal)):"")+
        (state.settings.manual?line("Указан вручную",state.settings.manual):"")+
        line("Получено / отправлено",["rx","tx"].map(k=>bytes(st.peers.reduce((n,p)=>n+p[k],0))).join(" / "))+
        diagnostics(st).map(h=>`<p class="hint warn">${h}</p>`).join("");
}

async function action(op,id){
    switch(op){
    case "close":return closePanel();
    case "settings":return settings();
    case "defaults":{
        const f=$("#modal form").elements;
        f.stun.value="stun.cloudflare.com:3478\nstun.l.google.com:19302";
        f.mode.value="economy";$("#modeField").hidden=false;$("#modeHelp").textContent=modes.economy[1];f.transport.value="auto";if(f.access)f.access.value="full";f.broker.value="broker.emqx.io:8883";f.port.value=0;f.manual.value="";return;
    }
    case "create":
    case "join":{
        const join=op==="join";
        return panel(join?"Войти по коду":"Создать сеть",`
        <p>${join?"Попросите у участника код, начинающийся с PB1.":"Отправьте один код всем участникам. К сети могут подключиться до 32 устройств."}</p>
        ${join?'<label>Код приглашения<textarea name="code" required rows="2" placeholder="PB1-…" autocapitalize="characters" spellcheck="false"></textarea></label>':""}
        <label>${join?"Название на этом устройстве":"Название сети"}<input name="name" maxlength="32" required value="${join?"Сеть друзей":""}" placeholder="Например, Команда"></label>
        <small>Ваше устройство · ${esc(state.settings.name)}</small>
        <div class="box">${state.settings.broker?`Обмен адресами через ${esc(state.settings.broker)}. Данные между устройствами идут напрямую.`:"Автопоиск отключён. Адресами нужно обменяться вручную."} ${!android&&(!state.settings.access||state.settings.access==="full")?"Участникам будут доступны все службы на виртуальном IP этого ПК. ":""}Подключайте только тех, кому доверяете.</div>
        ${actionRow(submit(join?"Войти и подключиться":"Создать и подключиться"))}`,op);
    }
    case "networks":
        return panel("Мои сети",state.networks.map(n=>`<div class="row">
        ${button("select",esc(n.name)+(n.id===selected?" ✓":""),"layers","quiet",n.id)}
        ${n.id===state.active?"":square("forget","Забыть сеть","trash",n.id)}</div>`).join("")+
        (state.active?'<p class="hint">Чтобы выбрать или добавить сеть, сначала отключитесь.</p>':createJoin()));
    case "select":
        if(state.active&&id!==selected)throw Error("Сначала отключитесь от текущей сети");
        selected=id;closePanel();render(state);return;
    case "forget":{
        const net=state.networks.find(n=>n.id===id);
        return panel("Забыть сеть?",`<p>Для повторного входа в «${esc(net.name)}» понадобится код. Другие участники сохранят доступ.</p>`+
            actionRow(button("networks","Назад"),button("delete","Забыть","trash","danger",id)));
    }
    case "delete":closePanel();render(await call("forget",{id}));return;
    case "invite":{
        const {value}=await call("invite",{id:selected});
        panel("Пригласить в сеть",`<p>В «${esc(current().name)}» можно войти по этому коду. Передавайте его только доверенным людям.</p>
            <div class="code">${esc(value)}</div><p>На другом устройстве выберите «Войти по коду». Используйте одинаковый сервер знакомства.</p>`+
            actionRow(button("copy","Скопировать","copy","primary",value),android?button("share","Поделиться",null,"secondary",value):"")+
            (state.active&&state.settings.broker&&state.settings.mode==="autonomous"?searchControl():""));
        updateDiscovery(state.status);
        return;
    }
    case "share":return call("share",{value:id});
    case "copy":return copy(id);
    case "connect":render(await call("connect",{id:selected}));return;
    case "stop":render(await call("stop"));return;
    case "check":{
        const result=await call("check",{id});
        testingIP=id;
        render(result);
        return;
    }
    case "access":render(await call(op,{id}));return;
    case "search":
        render(await call("search"));
        toast("Поиск запрошен на одну минуту");
        return;
    case "diagnostics":
        panel("Диагностика",`${brokerPanel(state.status)}<div id="diagnostic">${info(state.status)}</div>
        <h3>Ручной обмен</h3><p>Если сервер недоступен, войдите по одному коду, затем обменяйтесь адресами с каждым участником в обе стороны. Адрес действует 5 минут.</p>
        ${button("contact","Скопировать мой адрес","copy","secondary wide")}
        <label>Адрес участника<textarea name="code" required rows="2" placeholder="PB-A.…" spellcheck="false"></textarea></label>
        ${actionRow(submit("Добавить участника"))}`,"import");
        updateDiscovery(state.status);
        return;
    case "contact":return copy((await call("contact")).value);
    case "help":
        return panel("Как это работает?",`<h3>1. Создайте сеть</h3>
        <p>Разрешите VPN и пригласите друзей. Один код подходит для всей команды. Он даёт доступ к открытым сетевым службам устройств.</p>
        <h3>2. Войдите по коду</h3><p>На других устройствах используйте этот код и одинаковый сервер знакомства. Участники видят адреса друг друга. STUN определяет внешний IP и порт, а сервер MQTT передаёт зашифрованные объявления.</p>
        <h3>3. Подключайтесь по IP</h3><p>Нажмите на IP устройства со статусом «В сети» и вставьте его в игру или приложение. Приложения с поиском по UDP, например «Дружок», могут обнаружить друг друга автоматически.</p>
        <div class="box">В «Диагностике» видны задержка, запросы ping и ответы системы. В Windows по умолчанию разрешены входящие подключения от участников сети. Некоторые роутеры и операторы блокируют прямое соединение. Интернет-трафик остаётся вне VPN.</div>
        <p class="hint">Пиратская бухта · 0.1.0 beta 4</p>`);
    }
}
async function run(fn){
    if(busy)return;
    busy=true;
    try{await fn()}catch(e){showError(e)}finally{busy=false}
}
document.addEventListener("click",e=>{
    const el=e.target.closest("[data-do]");
    if(el)run(()=>action(el.dataset.do,el.dataset.id));
});
document.addEventListener("input",e=>{
    if(e.target.name==="broker")$("#modeField").hidden=!e.target.value.trim();
});
document.addEventListener("change",e=>{
    const el=e.target;
    if(el.name!=="mode")return;
    if(el.id!=="liveMode"){
        $("#modeHelp").textContent=modes[el.value][1];
        return;
    }
    if(busy){el.value=state.settings.mode||"regular";return}
    run(async()=>{
        try{
            render(await call("mode",{id:el.value}));
            toast("Режим сохранён");
        }catch(err){
            el.value=state.settings.mode||"regular";
            throw err;
        }
    });
});
document.addEventListener("submit",e=>{
    e.preventDefault();
    const form=e.target,op=form.dataset.op;
    run(async()=>{
        let data=Object.fromEntries(new FormData(form));
        if(op==="save"){data.port=Number(data.port);data={settings:data}}
        const res=await call(op,data);
        closePanel();
        if(op==="create"||op==="join"){
            selected=res.value;render(res);
            await action("connect");
            if(op==="create")await action("invite");
        }else{render(res);toast(op==="save"?"Настройки сохранены":"Адрес добавлен")}
    });
});
async function poll(){
    clearTimeout(ticker);
    if(!document.hidden&&!busy)await run(async()=>render(await call("state")));
    ticker=setTimeout(poll,1100);
}
document.addEventListener("visibilitychange",poll);
poll();
