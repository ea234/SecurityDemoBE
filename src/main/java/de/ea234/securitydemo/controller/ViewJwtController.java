package de.ea234.securitydemo.controller;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
@Profile("jpa")
public class ViewJwtController {

    @GetMapping("/jwt")
    public String jwtDemo() {
        return "jwt";
    }
}
