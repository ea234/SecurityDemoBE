
package de.ea234.securitydemo.controller;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

import de.ea234.securitydemo.security.oauth2.repository.OAuth2BenutzerRepository;
import de.ea234.securitydemo.security.user.entity.Authority;
import de.ea234.securitydemo.security.user.entity.Benutzer;
import de.ea234.securitydemo.security.user.repository.BenutzerRepository;

@Controller
@Profile ( "jpa" )
public class ViewDashboardController
{

  private final BenutzerRepository       benutzerRepository;

  private final OAuth2BenutzerRepository oauth2BenutzerRepository;

  /*
   * 
   * 
            <div class="compact-row"><span>iss</span><strong th:text="${oidcClaims['iss']}"></strong><span class="info" data-tooltip="Issuer: Identifiziert den Aussteller des Tokens, also den Identity Provider.">ⓘ</span></div>
            <div class="compact-row"><span>at_hash</span><strong th:text="${oidcClaims['at_hash']}"></strong><span class="info" data-tooltip="Access Token Hash: Hash-Wert des Access Tokens zur Integritätsprüfung.">ⓘ</span></div>
            <div class="compact-row"><span>sub</span><strong th:text="${oidcClaims['sub']}"></strong><span class="info" data-tooltip="Subject: Eindeutige Benutzerkennung innerhalb des Issuers.">ⓘ</span></div>
            <div class="compact-row"><span>nonce</span><strong th:text="${oidcClaims['nonce']}"></strong><span class="info" data-tooltip="Nonce: Einmaliger Wert zur Verknüpfung der Authentifizierungsanfrage mit dem ID Token.">ⓘ</span></div>
            <div class="compact-row"><span>sid</span><strong th:text="${oidcClaims['sid']}"></strong><span class="info" data-tooltip="Session ID: Eindeutige Kennung der Benutzersitzung beim Identity Provider.">ⓘ</span></div>
            <div class="compact-row"><span>aud</span><strong th:text="${oidcClaims['aud']}"></strong><span class="info" data-tooltip="Audience: Gibt an, für welchen Empfänger das Token bestimmt ist.">ⓘ</span></div>
            <div class="compact-row"><span>exp</span><strong th:text="${oidcClaims['exp']}"></strong><span class="info" data-tooltip="Expiration Time: Zeitpunkt, ab dem das Token nicht mehr gültig ist (Unix Timestamp).">ⓘ</span></div>
            <div class="compact-row"><span>typ</span><strong th:text="${oidcClaims['typ']}"></strong><span class="info" data-tooltip="Token Type: Kennzeichnet den Typ des Tokens.">ⓘ</span></div>
            <div class="compact-row"><span>acr</span><strong th:text="${oidcClaims['acr']}"></strong><span class="info" data-tooltip="Authentication Context Class Reference: Beschreibt das erreichte Authentifizierungsniveau.">ⓘ</span></div>
            <div class="compact-row"><span>azp</span><strong th:text="${oidcClaims['azp']}"></strong><span class="info" data-tooltip="Authorized Party: Client-ID des Clients, für den das Token ausgestellt wurde.">ⓘ</span></div>
            <div class="compact-row"><span>auth_time</span><strong th:text="${oidcClaims['auth_time']}"></strong><span class="info" data-tooltip="Authentication Time: Zeitpunkt der ursprünglichen Benutzerauthentifizierung (Unix Timestamp).">ⓘ</span></div>
            <div class="compact-row"><span>preferred_username</span><strong th:text="${oidcClaims['preferred_username']}"></strong><span class="info" data-tooltip="Bevorzugter Benutzername des Benutzers.">ⓘ</span></div>
            <div class="compact-row"><span>name</span><strong th:text="${oidcClaims['name']}"></strong><span class="info" data-tooltip="Vollständiger Name des Benutzers.">ⓘ</span></div>
            <div class="compact-row"><span>given_name</span><strong th:text="${oidcClaims['given_name']}"></strong><span class="info" data-tooltip="Vorname des Benutzers.">ⓘ</span></div>
            <div class="compact-row"><span>family_name</span><strong th:text="${oidcClaims['family_name']}"></strong><span class="info" data-tooltip="Nachname des Benutzers.">ⓘ</span></div>
            <div class="compact-row"><span>email</span><strong th:text="${oidcClaims['email']}"></strong><span class="info" data-tooltip="E-Mail-Adresse des Benutzers.">ⓘ</span></div>
            <div class="compact-row"><span>email_verified</span><strong th:text="${oidcClaims['email_verified']}"></strong><span class="info" data-tooltip="Gibt an, ob die E-Mail-Adresse vom Identity Provider verifiziert wurde.">ⓘ</span></div>
            <div class="compact-row"><span>iat</span><strong th:text="${oidcClaims['iat']}"></strong><span class="info" data-tooltip="Issued At: Zeitpunkt der Ausstellung des Tokens (Unix Timestamp).">ⓘ</span></div>
            <div class="compact-row"><span>jti</span><strong th:text="${oidcClaims['jti']}"></strong><span class="info" data-tooltip="JWT ID: Eindeutige Kennung des Tokens.">ⓘ</span></div>
            <div class="compact-row"><span>locale</span><strong th:text="${oidcClaims['locale']}"></strong><span class="info" data-tooltip="Bevorzugte Sprache bzw. Locale des Benutzers.">ⓘ</span></div>
            <div class="compact-row"><span>zoneinfo</span><strong th:text="${oidcClaims['zoneinfo']}"></strong><span class="info" data-tooltip="Zeitzone des Benutzers, üblicherweise als IANA-Zeitzonenkennung.">ⓘ</span></div>
            <div class="compact-row"><span>picture</span><strong th:text="${oidcClaims['picture']}"></strong><span class="info" data-tooltip="URL zu einem Profilbild des Benutzers.">ⓘ</span></div>
            <div class="compact-row"><span>updated_at</span><strong th:text="${oidcClaims['updated_at']}"></strong><span class="info" data-tooltip="Zeitpunkt der letzten Aktualisierung der Benutzerinformationen (Unix Timestamp).">ⓘ</span></div>
   * 
   * 
   * 
   */
  
  /*
   * Claims, die nicht im Dashboard angezeigt werden.
   * Zugangsdaten und sicherheitsrelevante Protokollwerte
   * werden grundsätzlich ausgeschlossen.
   * 
   * ES IST EINE DEMO ANWENDUNG, DAHER KÖNNEN UND SOLLEN DIESE WERTE AUSGEGEBEN WERDEN.
   */
  private static final Set< String >     EXCLUDED_CLAIMS = Set.of( "" );

  //"nonce",
  //"at_hash",
  //"c_hash",
  //"access_token",
  //"refresh_token",
  //"id_token",
  //"token",
  //"password"

  public ViewDashboardController( BenutzerRepository benutzerRepository, OAuth2BenutzerRepository oauth2BenutzerRepository )
  {
    this.benutzerRepository = benutzerRepository;
    this.oauth2BenutzerRepository = oauth2BenutzerRepository;
  }

  @GetMapping ( "/dashboard" )
  public String dashboard( Authentication authentication, Model model )
  {

    Object principal = authentication.getPrincipal();

    List< String > authorities = authentication.getAuthorities().stream().map( GrantedAuthority::getAuthority ).sorted().toList();

    // Allgemeine Informationen

    model.addAttribute( "username", authentication.getName() );
    model.addAttribute( "authorities", authorities );
    model.addAttribute( "authenticationType", "Unbekannt" );

    model.addAttribute( "isJpa", false );
    model.addAttribute( "isOidc", false );

    // Authentifizierungsverfahren erkennen

    if ( principal instanceof OidcUser oidcUser )
    {

      loadOidcInformation( authentication, oidcUser, model );

    }
    else if ( principal instanceof Benutzer benutzer )
    {

      loadJpaInformation( benutzer, model );

    }
    else if ( principal instanceof UserDetails userDetails )
    {

      Benutzer benutzer = benutzerRepository.findByUsername( userDetails.getUsername() ).orElse( null );

      loadJpaInformation( benutzer, model );
    }

    return "dashboard";
  }

  /*
   * =====================================================
   * JPA / LOKALE BENUTZERANMELDUNG
   * =====================================================
   */

  private void loadJpaInformation( Benutzer benutzer, Model model )
  {

    model.addAttribute( "authenticationType", "JPA / Datenbank" );

    model.addAttribute( "isJpa", true );

    if ( benutzer == null )
    {
      return;
    }

    // Benutzerinformationen

    Map< String, Object > userData = new LinkedHashMap<>();

    userData.put( "id", benutzer.getId() );
    userData.put( "username", benutzer.getUsername() );
    userData.put( "enable", benutzer.isEnable() );
    userData.put( "locked", benutzer.isLocked() );

    userData.put( "accountNonExpired", benutzer.isAccountNonExpired() );

    userData.put( "accountNonLocked", benutzer.isAccountNonLocked() );

    userData.put( "credentialsNonExpired", benutzer.isCredentialsNonExpired() );

    userData.put( "enabled", benutzer.isEnabled() );

    model.addAttribute( "jpaUser", userData );

    // Authorities einschließlich Datenbank-ID

    List< Map< String, Object > > jpaAuthorities = new ArrayList<>();

    if ( benutzer.getAuthorities() != null )
    {

      for ( GrantedAuthority grantedAuthority : benutzer.getAuthorities() )
      {

        if ( grantedAuthority instanceof Authority authority )
        {

          Map< String, Object > entry = new LinkedHashMap<>();

          entry.put( "id", authority.getId() );

          entry.put( "authority", authority.getAuthority() );

          jpaAuthorities.add( entry );
        }
      }
    }

    model.addAttribute( "jpaAuthorities", jpaAuthorities );
  }

  /*
   * =====================================================
   * KEYCLOAK / OPENID CONNECT
   * =====================================================
   */

  private void loadOidcInformation( Authentication authentication, OidcUser oidcUser, Model model )
  {

    model.addAttribute( "authenticationType", "Keycloak / OpenID Connect" );

    model.addAttribute( "isOidc", true );

    // Registration-ID ermitteln

    String registrationId = null;

    if ( authentication instanceof OAuth2AuthenticationToken oauthToken )
    {

      registrationId = oauthToken.getAuthorizedClientRegistrationId();
    }

    model.addAttribute( "registrationId", registrationId );

    // Sämtliche verfügbaren und zulässigen OIDC-Claims

    Map< String, Object > claims = new LinkedHashMap<>();

    oidcUser.getClaims().forEach( ( key, value ) -> {

      if ( value == null )
      {
        return;
      }

      if ( EXCLUDED_CLAIMS.contains( key.toLowerCase( Locale.ROOT ) ) )
      {
        return;
      }

      claims.put( key, value );
    } );

    model.addAttribute( "oidcClaims", claims );

    // Keycloak-Realm-Rollen

    List< String > realmRoles = new ArrayList<>();

    Object realmAccessObject = oidcUser.getClaim( "realm_access" );

    if ( realmAccessObject instanceof Map< ? , ? > realmAccess )
    {
      Object rolesObject = realmAccess.get( "roles" );

      if ( rolesObject instanceof Iterable< ? > roles )
      {
        for ( Object role : roles )
        {
          if ( role instanceof String roleName )
          {
            realmRoles.add( roleName );
          }
        }
      }
    }

    realmRoles.sort( String::compareTo );

    model.addAttribute( "realmRoles", realmRoles );

    // Tatsächliche OIDC-Authorities

    List< String > oidcAuthorities = oidcUser.getAuthorities().stream().map( GrantedAuthority::getAuthority ).sorted().toList();

    model.addAttribute( "oidcAuthorities", oidcAuthorities );

    // OAuth2-Benutzer aus der lokalen Datenbank

    if ( registrationId == null || oidcUser.getSubject() == null )
    {
      return;
    }

    String provider = registrationId.toUpperCase( Locale.ROOT );

    oauth2BenutzerRepository.findByProviderAndProviderUserId( provider, oidcUser.getSubject() ).ifPresent( benutzer -> {

      Map< String, Object > oauthData = new LinkedHashMap<>();

      oauthData.put( "id", benutzer.getId() );

      oauthData.put( "provider", benutzer.getProvider() );

      oauthData.put( "providerUserId", benutzer.getProviderUserId() );

      oauthData.put( "username", benutzer.getUsername() );

      oauthData.put( "email", benutzer.getEmail() );

      oauthData.put( "firstName", benutzer.getFirstName() );

      oauthData.put( "lastName", benutzer.getLastName() );

      oauthData.put( "enabled", benutzer.isEnabled() );

      oauthData.put( "createdAt", benutzer.getCreatedAt() );

      oauthData.put( "updatedAt", benutzer.getUpdatedAt() );

      model.addAttribute( "oauth2User", oauthData );
    } );
  }
}
