/* Finds a number that, after the puzzle, gives a SHA-256 hash starting with CHECK.bits zero bits. It has its own
   SHA-256, because browsers only offer theirs on https. It works in short turns, so the page keeps moving. */
(function(){
var K=[],H=[],i,j,n=2;
function frac(x){return (x-Math.floor(x))*4294967296|0;}
for(i=0;H.length<8||K.length<64;n++){for(j=2;j*j<=n;j++)if(n%j===0)break;if(j*j>n){if(H.length<8)H.push(frac(Math.pow(n,1/2)));K.push(frac(Math.pow(n,1/3)));}}
function sha(str){
 var b=unescape(encodeURIComponent(str)),l=b.length,w=[],h=H.slice(),a,t,k,x;
 for(i=0;i<l;i++)w[i>>2]|=b.charCodeAt(i)<<(24-(i%4)*8);
 w[l>>2]|=0x80<<(24-(l%4)*8);w[((l+8>>6)<<4)+15]=l*8;
 for(j=0;j<w.length;j+=16){
  a=h.slice();var W=[];
  for(i=0;i<64;i++){
   if(i<16)W[i]=w[j+i]|0;else{var s0=W[i-15],s1=W[i-2];
    W[i]=(((s0>>>7|s0<<25)^(s0>>>18|s0<<14)^(s0>>>3))+W[i-7]+((s1>>>17|s1<<15)^(s1>>>19|s1<<13)^(s1>>>10))+W[i-16])|0;}
   var e=a[4];t=a[7]+((e>>>6|e<<26)^(e>>>11|e<<21)^(e>>>25|e<<7))+((e&a[5])^(~e&a[6]))+K[i]+W[i];
   var c=a[0];k=((c>>>2|c<<30)^(c>>>13|c<<19)^(c>>>22|c<<10))+((c&a[1])^(c&a[2])^(a[1]&a[2]));
   a=[(t+k)|0].concat(a);a[4]=(a[4]+t)|0;a.length=8;
  }
  for(i=0;i<8;i++)h[i]=(h[i]+a[i])|0;
 }
 return h;
}
function zeros(h){var z=0;for(var q=0;q<8;q++){var v=h[q]>>>0;if(v===0){z+=32;continue;}return z+Math.clz32(v);}return z;}
var nonce=0,bar=document.getElementById('bar'),expect=Math.pow(2,CHECK.bits);
function go(){
 var end=Date.now()+40;
 while(Date.now()<end){
  if(zeros(sha(CHECK.puzzle+nonce))>=CHECK.bits){
   bar.style.width='100%';
   location.replace(CHECK.verify+'?puzzle='+encodeURIComponent(CHECK.puzzle)+'&answer='+nonce+'&return='+encodeURIComponent(CHECK.back));
   return;
  }
  nonce++;
 }
 bar.style.width=Math.min(95,100*nonce/expect)+'%';
 setTimeout(go,0);
}
setTimeout(go,50);
})();
