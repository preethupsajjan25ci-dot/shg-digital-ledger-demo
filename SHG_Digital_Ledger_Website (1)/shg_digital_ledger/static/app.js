let currentLang=localStorage.getItem("shg-lang")||"en";
function applyLang(){document.querySelectorAll("[data-en][data-kn]").forEach(el=>{el.textContent=el.getAttribute(currentLang==="kn"?"data-kn":"data-en")});document.documentElement.lang=currentLang==="kn"?"kn":"en"}
function toggleLang(){currentLang=currentLang==="en"?"kn":"en";localStorage.setItem("shg-lang",currentLang);applyLang()}
document.addEventListener("DOMContentLoaded",applyLang);