@echo off
net session >nul 2>&1
if errorlevel 1 goto semadmin
netsh http add urlacl url=http://+:8080/ sddl=D:(A;;GX;;;WD) >nul 2>&1
netsh advfirewall firewall delete rule name="Painel 8080" >nul 2>&1
netsh advfirewall firewall add rule name="Painel 8080" dir=in action=allow protocol=TCP localport=8080 >nul
echo Pronto. Feche o painel (Parar Painel.bat), abra de novo (Iniciar Painel.bat) e use o endereco que aparece em "Quem esta usando".
pause
exit /b
:semadmin
echo Clique com o botao direito neste arquivo e escolha "Executar como administrador".
pause
