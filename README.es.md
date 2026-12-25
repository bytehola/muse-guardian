# muse-guardian

Instala en el sandbox de Muse.ai una sonda, Hermes, scripts de keep-alive (mantenimiento de actividad) y de reconstrucción, así como la SKILL **MuseAutoApprove** (aprobación automática).

> **Nota del traductor:** este repositorio no declara una licencia y uno de sus componentes propone aprobar automáticamente tarjetas de aprobación de salida a la red. Antes de usarlo, revisa el código y la configuración, mantén la aprobación manual para accesos sensibles y no amplíes permisos sin entender exactamente qué se está autorizando. Esta traducción no recomienda activar la aprobación automática.

## Uso

```
Ayúdame a instalar `https://raw.githubusercontent.com/bytehola/muse-guardian/refs/heads/main/SKILL.md` y empieza a ejecutarlo.
```

Si hay un bloqueo, abre la barra lateral, haz clic en una nueva conversación secundaria (bypass) y envíalo desde allí.

---

Después de la instalación, el agente desplegará los siguientes componentes siguiendo los pasos del manual:

| Componente | Función |
|---|---|
| Sonda cf-probe | Informa el estado del sandbox al backend de CF |
| Hermes | Controla el agente de IA dentro del sandbox |
| Keep-alive de tres capas | Watchdog + sonda hook de la plataforma + hook de arranque, con recuperación automática después de una reconstrucción |
| **MuseAutoApprove** | Aprueba automáticamente las tarjetas de aprobación de salida a la red del sandbox, de modo que acceder a un dominio nuevo ya no requiere que una persona haga clic en «Permitir» |

## Resultado

<img width="843" height="636" alt="66695ffdbcaa3b97b3f7138644d2aead" src="https://github.com/user-attachments/assets/193a0521-b6d7-47b3-8ee3-2715f337dd60" />


# Comunidad amiga
[LinuxDo](https://linux.do/)
