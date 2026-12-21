'use strict'
const $=s=>document.querySelector(s),all=s=>[...document.querySelectorAll(s)]
const reduced=matchMedia('(prefers-reduced-motion:reduce)')
let running=!reduced.matches, dark=false, en=false, mode=0
const RELEASES='https://github.com/weir9943/weir-clash/releases'
const RELEASES_LATEST=RELEASES+'/latest'
let release=null, releaseFailed=false
const PREVIEWS={
 ink:{zh:'03_overview_ink_main.png',en:'03_overview_ink_en.png'},
 paper:{zh:'01_overview_paper_main.png',en:'01_overview_paper_en.png'}
}
Object.values(PREVIEWS).forEach(pair=>Object.values(pair).forEach(src=>{new Image().src='./'+src}))

function render(){
 $('#desc').textContent=(en?['Rules decide which connections use a proxy.','All connections use a proxy.','All connections bypass the proxy.']:
  ['按规则决定哪些连接走代理。','所有连接都走代理。','所有连接都直接访问目标。'])[mode]
 all('.modes button').forEach((b,i)=>b.setAttribute('aria-pressed',mode===i))
 $('#motion').textContent=running?'Ⅱ':'▷'
 $('#motion').title=en?(running?'Pause animation':'Play animation'):(running?'暂停动画':'播放动画')
 $('#motion').setAttribute('aria-label',$('#motion').title)
 document.body.classList.toggle('paused',!running)
}

function megabytes(bytes){
 return (bytes/1048576).toFixed(1)+' MB'
}

function setLink(id,href,label){
 const el=document.getElementById(id)
 if(!el)return
 if(href)el.href=href
 if(label!=null)el.textContent=label
}

function renderPreview(){
 const lang=en?'en':'zh'
 const ink=$('#shot-ink'), paper=$('#shot-paper')
 if(ink)ink.src='./'+PREVIEWS.ink[lang]
 if(paper)paper.src='./'+PREVIEWS.paper[lang]
}

function renderRelease(){
 const badge=$('#release-badge')
 const content=$('#verify-content')
 const fallback=$('#verify-fallback')
 if(!release){
  badge.hidden=true
  setLink('primary-download',RELEASES_LATEST)
  $('#primary-label').textContent=en?'Get latest release on GitHub':'从 GitHub 获取最新版本'
  $('#primary-meta').textContent='GitHub Releases'
  setLink('alt-other',RELEASES,en?'All installers':'全部安装程序')
  setLink('alt-portable',RELEASES,en?'Portable ZIP':'便携压缩包')
  content.hidden=true
  fallback.hidden=!releaseFailed
  return
 }
 const lang=en?'en':'zh'
 const other=en?'zh':'en'
 const setup=release.assets[lang].setup
 const portable=release.assets[lang].portable
 const otherSetup=release.assets[other].setup
 const langName=code=>code==='zh'?(en?'Chinese':'中文'):(en?'English':'英文')
 badge.hidden=false
 badge.textContent='v'+release.version+' · '+release.published_date+' UTC'
 setLink('primary-download',setup.url)
 $('#primary-label').textContent=en?'Download English installer':'下载中文安装程序'
 $('#primary-meta').textContent=setup.filename+' · '+megabytes(setup.size)
 setLink('alt-other',otherSetup.url,langName(other)+(en?' installer':'安装程序')+' · '+otherSetup.filename+' · '+megabytes(otherSetup.size))
 setLink('alt-portable',portable.url,(en?'Portable ZIP':'便携压缩包')+' · '+portable.filename+' · '+megabytes(portable.size))
 content.hidden=false
 fallback.hidden=true
 const hashes={
  'hash-zh-setup':release.assets.zh.setup,
  'hash-zh-portable':release.assets.zh.portable,
  'hash-en-setup':release.assets.en.setup,
  'hash-en-portable':release.assets.en.portable
 }
 Object.entries(hashes).forEach(([id,item])=>{$('#'+id).textContent=item.sha256})
 $('#minisign-key').textContent=release.verification.minisign_public_key
 setLink('link-sha256sums',release.verification.sha256sums.url,release.verification.sha256sums.filename)
 setLink('link-sha256sums-sig',release.verification.sha256sums.minisig_url,release.verification.sha256sums.filename+'.minisig')
 setLink('link-zh-sig',release.verification.installer_signatures.zh,release.assets.zh.setup.filename+'.minisig')
 setLink('link-en-sig',release.verification.installer_signatures.en,release.assets.en.setup.filename+'.minisig')
 $('#verify-command').textContent="$f = '"+setup.filename+"'; (Get-FileHash $f -Algorithm SHA256).Hash -ieq '"+setup.sha256+"'"
}

function loadRelease(){
 fetch('./release-latest.json?ts='+Date.now(),{cache:'no-store'})
  .then(response=>{
   if(!response.ok)throw new Error('manifest unavailable')
   return response.json()
  })
  .then(data=>{
   if(!data||data.schema_version!==1||!data.assets||!data.assets.zh||!data.assets.en)throw new Error('manifest invalid')
   release=data
   releaseFailed=false
   renderRelease()
  })
  .catch(()=>{
   release=null
   releaseFailed=true
   renderRelease()
  })
}

all('.modes button').forEach((b,i)=>b.onclick=()=>{mode=i;render()})
$('.theme').onclick=()=>{dark=document.body.classList.toggle('dark')}
$('.lang').onclick=()=>{
 en=!en
 document.documentElement.lang=en?'en':'zh-CN'
 document.title=en?'Weir — Windows proxy controller':'Weir — Windows 代理控制器'
 all('[data-en]').forEach(el=>{
  el.dataset.zh??=el.textContent
  el.textContent=en?el.dataset.en:el.dataset.zh
 })
 render()
 renderPreview()
 renderRelease()
}
$('#motion').onclick=()=>{running=!running;render()}
reduced.onchange=()=>{running=!reduced.matches;render()}
function split(pos){
 $('.split').style.setProperty('--pos',pos+'%')
 $('#divider').value=pos
}
$('#divider').oninput=e=>split(e.target.value)
all('[data-pos]').forEach(b=>b.onclick=()=>split(b.dataset.pos))
render()
renderPreview()
renderRelease()
loadRelease()
