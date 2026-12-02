
package de.ea234.securitydemo.security.oauth2.service;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import org.springframework.context.annotation.Profile;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import de.ea234.securitydemo.security.oauth2.entity.OAuth2Benutzer;
import de.ea234.securitydemo.security.oauth2.repository.OAuth2BenutzerRepository;

@Service
@Profile("jpa")
public class OAuth2UserService implements
        org.springframework.security.oauth2.client.userinfo.OAuth2UserService<OidcUserRequest, OidcUser> {

    private final OAuth2BenutzerRepository repository;

    private final OidcUserService delegate = new OidcUserService();

    public OAuth2UserService(OAuth2BenutzerRepository repository) {
        this.repository = repository;
    }

    @Override
    @Transactional
    public OidcUser loadUser(OidcUserRequest userRequest)
            throws OAuth2AuthenticationException {

        // Originalen OIDC-Benutzer laden
        OidcUser oidcUser = delegate.loadUser(userRequest);

        // Provider und eindeutige Benutzer-ID ermitteln
        String provider = userRequest.getClientRegistration()
                .getRegistrationId()
                .toUpperCase(Locale.ROOT);

        String providerUserId = oidcUser.getSubject();

        // OIDC-Attribute lesen
        String username = oidcUser.getClaimAsString("preferred_username");
        String email = oidcUser.getClaimAsString("email");
        String firstName = oidcUser.getClaimAsString("given_name");
        String lastName = oidcUser.getClaimAsString("family_name");

        if (username == null || username.isBlank()) {
            username = providerUserId;
        }

        // Vorhandenen Benutzer suchen
        var optionalBenutzer =
                repository.findByProviderAndProviderUserId(
                        provider, providerUserId);

        // Deaktivierte Benutzer zurückweisen
        if (optionalBenutzer.isPresent()
                && !optionalBenutzer.get().isEnabled()) {

            throw new OAuth2AuthenticationException(
                    new OAuth2Error(
                            "access_denied",
                            "Dieser Benutzer ist deaktiviert.",
                            null));
        }

        // Benutzer verwenden oder neu anlegen
        OAuth2Benutzer benutzer =
                optionalBenutzer.orElseGet(OAuth2Benutzer::new);

        // Benutzerdaten aktualisieren
        benutzer.setProvider(provider);
        benutzer.setProviderUserId(providerUserId);
        benutzer.setUsername(username);
        benutzer.setEmail(email);
        benutzer.setFirstName(firstName);
        benutzer.setLastName(lastName);

        repository.save(benutzer);

        // Vorhandene OIDC-Authorities übernehmen
        Set<GrantedAuthority> authorities =
                new LinkedHashSet<>(oidcUser.getAuthorities());

        // Keycloak-Realm-Rollen auslesen
        Object realmAccessObject =
                oidcUser.getClaim("realm_access");

        if (realmAccessObject instanceof Map<?, ?> realmAccess) {

            Object rolesObject = realmAccess.get("roles");

            if (rolesObject instanceof Collection<?> roles) {

                for (Object roleObject : roles) {

                    if (!(roleObject instanceof String role)) {
                        continue;
                    }

                    switch (role) {
                        case "ADMIN" ->
                            authorities.add(
                                new SimpleGrantedAuthority("ROLE_ADMIN"));

                        case "USER" ->
                            authorities.add(
                                new SimpleGrantedAuthority("ROLE_USER"));

                        default -> {
                            // Andere Keycloak-Rollen werden ignoriert.
                        }
                    }
                }
            }
        }

        // OIDC-Benutzer mit erweiterten Authorities zurückgeben
        return new DefaultOidcUser(
                authorities,
                oidcUser.getIdToken(),
                oidcUser.getUserInfo(),
                "sub");
    }
}
