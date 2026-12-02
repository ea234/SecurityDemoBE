
package de.ea234.securitydemo.controller;

import java.util.List;

import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
@Profile("jpa")
public class ViewDashboardController {

    @GetMapping("/dashboard")
    public String dashboard(
            Authentication authentication,
            Model model) {

        Object principal = authentication.getPrincipal();

        String authenticationType;

        if (principal instanceof OidcUser) {
            authenticationType = "Keycloak / OpenID Connect";
        } else if (principal instanceof UserDetails) {
            authenticationType = "JPA / Datenbank";
        } else {
            authenticationType = "Unbekannt";
        }

        List<String> authorities = authentication.getAuthorities()
            .stream()
            .map(GrantedAuthority::getAuthority)
            .toList();

        model.addAttribute("username", authentication.getName());
        model.addAttribute("authenticationType", authenticationType);
        model.addAttribute("authorities", authorities);

        return "dashboard";
    }
}
