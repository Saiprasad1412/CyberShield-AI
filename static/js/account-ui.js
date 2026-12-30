(() => {
  for (const button of document.querySelectorAll(".password-toggle")) {
    const field=document.getElementById(button.getAttribute("aria-controls"));
    button.addEventListener("click",()=>{const shown=field.type==="password";field.type=shown?"text":"password";button.setAttribute("aria-label",shown?"Hide password":"Show password");button.classList.toggle("revealed",shown);});
  }
  const p=document.getElementById("password"),c=document.getElementById("confirm_password"),hint=document.getElementById("password-match");
  if(p&&c&&hint){
    const verify=()=>{const mismatch=!!c.value&&p.value!==c.value;c.setCustomValidity(mismatch?"Passwords must match.":"");hint.textContent=mismatch?"Passwords do not match.":c.value?"Passwords match.":"";hint.classList.toggle("mismatch",mismatch);};
    p.addEventListener("input",verify);c.addEventListener("input",verify);
  }
})();
