'use strict'
const canvas=$('#flow'),ctx=canvas.getContext('2d'),bounds=$('#bounds')
const preview=$('.split'), desktop=$('#desktop'), stage=$('.stage')
const {sin,cos}=Math, tau=Math.PI*2
const clamp=v=>Math.max(0,Math.min(1,v))
const mix=(a,b,p)=>a+(b-a)*p
function ease(a,b,x){
 const v=clamp((x-a)/(b-a))
 return v*v*(3-2*v)
}
let box,mobile,t=0,dx=0,dy=0,hoverX=0,hoverY=0,splitA=1,splitB=0
let last=0,visible=true,previous='',distance,arrival,manual=false
const threads=Array.from({length:156},()=>new Float64Array(14))
function resize(){
 const w=canvas.clientWidth,h=canvas.clientHeight,d=Math.min(devicePixelRatio,2,3200/w)
 canvas.width=Math.round(w*d); canvas.height=Math.round(h*d)
 ctx.setTransform(d,0,0,d,0,0)
 const a=canvas.getBoundingClientRect(),b=bounds.getBoundingClientRect()
 box={width:w,x:b.left-a.left,y:b.top-a.top,w:b.width,h:b.height}
 mobile=w<=760
 distance=box.y+box.h
 arrival=Math.max(1,Math.min(desktop.offsetTop,document.documentElement.scrollHeight-innerHeight))
 previous=''
}
// Two cubic segments share a tangent. On scroll the control points settle
// onto the rule above the mode selector, without pinning the page.
function shape(r,j,branch,fold){
 const k=j-.5, phase=t*.66
 const sway=sin(phase+2.6*j)
 const crest=.5+.5*cos(t*.53+3.2*j)
 const offset=dx*(1-fold)
 const x=.56+.058*k+.036*sin(phase*.69)+offset
 const y=.035+.28*j+.074*sway+dy
 const z=.94-.54*branch+.235*k+.094*sin(t*.55+j*3)+dy
 r[0]=.012+.135*j
 r[1]=.555+.175*k+.056*sway
 r[2]=.36+.09*k+offset
 r[3]=r[1]+.065*sin(phase+4*j)
 r[4]=x-.185
 r[5]=y
 r[6]=x
 r[7]=(y+z)*.5
 r[8]=x+.185
 r[9]=z
 r[10]=.64+.23*k+.085*crest+offset
 r[11]=.63-.385*branch+.34*k+.072*sway
 r[12]=1.08
 r[13]=r[11]+.095*cos(phase*.79+3*j)
 for(let n=0;n<14;n+=2){
  const u=n/12
  const pull=fold+fold*(1-fold)*(.58-.92*u+.42*k)
  r[n]=mix(r[n]*box.w,(u*box.width*.98+box.width*.06-box.x),fold*fold)
  r[n+1]=mix(r[n+1],.999,pull)*box.h
 }
}
function point(r,u,axis){
 const i=u<.5?axis:axis+6,v=u<.5?u*2:u*2-1,s=1-v
 return r[i]*s*s*s+3*r[i+2]*s*s*v+3*r[i+4]*s*v*v+r[i+6]*v*v*v
}
function draw(fold){
 ctx.clearRect(0,0,canvas.width,canvas.height)
 if(fold>=1)return
 ctx.save()
 ctx.translate(box.x,box.y)
 const blue=dark?'#80b5ff':'#1045fa'
 const light=dark?'#a9f1ff':'#3397ff'
 const fade=ctx.createLinearGradient(0,0,box.w,0)
 fade.addColorStop(0,blue+'00')
 fade.addColorStop(.21,blue)
 fade.addColorStop(.48,light)
 fade.addColorStop(.72,blue)
 fade.addColorStop(1,blue)
 const count=mobile?42:78, strength=1-ease(.77,1,fold)
 ctx.strokeStyle=fade
 ctx.lineWidth=mobile?.73:Math.min(1.23,.56+box.w/2450)
 for(let i=0;i<count*2;i++){
  const j=i%count/(count-1), r=threads[i]
  shape(r,j,i<count?splitA:splitB,fold)
  ctx.globalAlpha=strength*(i<count?.88:.64)*(.43+.57*sin(Math.PI*(.08+.84*j)))
  ctx.beginPath()
  ctx.moveTo(r[0],r[1])
  ctx.bezierCurveTo(r[2],r[3],r[4],r[5],r[6],r[7])
  ctx.bezierCurveTo(r[8],r[9],r[10],r[11],r[12],r[13])
  ctx.stroke()
 }
 // Short highlights follow the actual paths, including during mode changes.
 ctx.lineCap='round'
 for(let i=0;i<count*2;i+=5){
  const u=(t*(.086+.02*sin(i))+i*.618+fold*.24)%1
  const r=threads[i],radius=(mobile?1.4:2.2)+.6*sin(i)
  const alpha=strength*ease(.08,.24,u)*(1-ease(.91,1,u))
  const x=point(r,u,0),y=point(r,u,1)
  ctx.globalAlpha=alpha*ease(0,.22,x/box.w)
  ctx.fillStyle=blue
  ctx.beginPath();ctx.arc(x,y,radius,0,tau);ctx.fill()
  if(i%3===0){
   ctx.lineWidth=radius*.75
   ctx.strokeStyle=dark?'#efffff':'#ffffff'
   ctx.beginPath()
   for(let s=0;s<8;s++){
    const v=Math.max(0,u-.004*s)
    ctx.lineTo(point(r,v,0),point(r,v,1))
   }
   ctx.stroke()
  }
 }
 ctx.restore()
}
function transition(y){
 const p=running?ease(.17,1,y/arrival):1
 preview.style.transform=p===1?'none':'perspective(1500px) translateY('+((1-p)*34)+'px) rotateX('+((1-p)*6)+'deg) scale('+( .938+.062*p)+')'
 desktop.style.setProperty('--enter',p)
 if(!manual)split(48+(1-p)*37)
}
function frame(now){
 requestAnimationFrame(frame)
 const y=Math.max(0,scrollY)
 const state=[mode,dark,running,y].join()
 if(document.hidden)return
 if(previous!==state)transition(y)
 if(previous===state&&(!visible||!running||now-last<15))return
 previous=state
 const dt=Math.min(.055,(now-last)/1000)
 last=now
 if(running)t+=dt
 const smooth=running?1-Math.exp(-dt*6):1
 splitA=mix(splitA,+(mode!==2),smooth)
 splitB=mix(splitB,+(mode===1),smooth)
 dx=mix(dx,hoverX,smooth)
 dy=mix(dy,hoverY,smooth)
 draw(running?ease(.02,.97,y/distance):0)
}
bounds.onpointermove=e=>{
 if(e.pointerType==='touch')return
 hoverX=(e.offsetX/box.w-.5)*.12
 hoverY=(e.offsetY/box.h-.5)*.29
}
bounds.onpointerleave=()=>{hoverX=hoverY=0}
$('#divider').addEventListener('input',()=>manual=true)
all('[data-pos]').forEach(b=>b.addEventListener('click',()=>manual=true))
new IntersectionObserver(([entry])=>{visible=entry.isIntersecting;previous=''}).observe(stage)
const observer=new ResizeObserver(resize)
for(const el of [canvas,bounds,desktop])observer.observe(el)
resize()
requestAnimationFrame(frame)

