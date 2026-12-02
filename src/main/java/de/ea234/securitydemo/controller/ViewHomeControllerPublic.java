
package de.ea234.securitydemo.controller;

import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
@Profile("jpa")
public class ViewHomeControllerPublic {

    @GetMapping("/")
    public String home() {
        return "home";
    }
}
