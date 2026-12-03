package de.ea234.securitydemo.security.jpa.controller;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
@Profile("jpa")
public class ViewJpaLoginController {

    @GetMapping("/login")
    public String login() {
        return "jpalogin";
    }
}
