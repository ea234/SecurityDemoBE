
package de.ea234.securitydemo.controller;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

import de.ea234.securitydemo.security.oauth2.service.KeycloakStatusService;

@Controller
@Profile ( "jpa" )
public class ViewHomeControllerPublic
{

  private final KeycloakStatusService keycloakStatusService;

  public ViewHomeControllerPublic( KeycloakStatusService keycloakStatusService )
  {
    this.keycloakStatusService = keycloakStatusService;
  }

  @GetMapping ( "/" )
  public String home( Model model, 
      @RequestParam ( name = "keycloakUnavailable", defaultValue = "false" ) boolean keycloakUnavailable )
  {
    model.addAttribute( "keycloakAvailable", keycloakStatusService.isAvailable() );

    model.addAttribute( "keycloakUnavailable", keycloakUnavailable );

    return "home";
  }
}
