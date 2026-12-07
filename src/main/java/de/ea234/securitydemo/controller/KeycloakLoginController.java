
package de.ea234.securitydemo.controller;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

import de.ea234.securitydemo.security.oauth2.service.KeycloakStatusService;

@Controller
@Profile ( "jpa" )
public class KeycloakLoginController
{

  private final KeycloakStatusService keycloakStatusService;

  public KeycloakLoginController( KeycloakStatusService keycloakStatusService )
  {
    this.keycloakStatusService = keycloakStatusService;
  }

  @GetMapping ( "/keycloak/login" )
  public String login()
  {
    if ( !keycloakStatusService.isAvailable() )
    {
      return "redirect:/?keycloakUnavailable";
    }

    return "redirect:/oauth2/authorization/keycloak";
  }
}
