global without sharing class EntraSamlJitHandler implements Auth.SamlJitHandler {
    // Configure these values for your environment before enabling the handler.
    // The assigned Entra enterprise app must require user assignment.
    @TestVisible private static Id expectedProviderId = null;
    @TestVisible private static String allowedUpnDomain = null;
    // Optional explicit mapping for ONE approved pre-existing identity.
    @TestVisible private static Id existingUserId = null;
    @TestVisible private static String existingEntraObjectId = null;
    @TestVisible private static String existingSalesforceUsername = null;
    private class DeniedException extends Exception {}

    private static void require(Boolean ok, String code) {
        if (ok != true) throw new DeniedException('Entra sign-in denied ' + code);
    }

    private static void validate(Id provider, Id community, Id portal, String oid, Map<String,String> claims) {
        require(expectedProviderId != null && provider == expectedProviderId && community == null && portal == null && claims != null, 'J01');
        require(oid != null && Pattern.matches('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}',oid), 'J02');
        require(!claims.containsKey('EntraObjectId') || oid.equals(claims.get('EntraObjectId')), 'J03');
    }

    // Never link an existing account based solely on email or username.
    // Preserve federation identifiers already used by another SSO provider.
    private static User existingAccount() {
        User u = [SELECT Id, IsActive, Username FROM User WHERE Id = :existingUserId];
        require(u.IsActive && String.isNotBlank(existingSalesforceUsername) && u.Username == existingSalesforceUsername, 'J04');
        return new User(Id=u.Id);
    }

    private static String login(Map<String,String> claims) {
        String upn = claims.get('User.Username');
        require(String.isNotBlank(upn) && upn.length() <= 80 &&
            String.isNotBlank(allowedUpnDomain) && allowedUpnDomain.startsWith('@') && upn.toLowerCase().endsWith(allowedUpnDomain.toLowerCase()) && !upn.contains('#') &&
            Pattern.matches('[^\\s@]+@[^\\s@]+',upn), 'J05');
        return upn;
    }

    global User createUser(Id provider, Id community, Id portal, String oid,
                           Map<String,String> claims, String assertion) {
        validate(provider,community,portal,oid,claims);
        if (existingUserId != null && oid == existingEntraObjectId) return existingAccount();
        String upn = login(claims);
        String mail = claims.get('User.Email');
        String last = claims.get('User.LastName');
        require(String.isNotBlank(mail) && String.isNotBlank(last) &&
            Pattern.matches('[^\\s@]+@[^\\s@]+',mail), 'J06');
        require([SELECT COUNT() FROM User WHERE Username = :upn OR Email = :mail
                 OR FederationIdentifier = :oid OR Username = :mail OR Email = :upn] == 0, 'J07');
        Profile p = [SELECT Id FROM Profile WHERE Name = 'Minimum Access - Salesforce' LIMIT 1];
        return new User(Username=upn, Email=mail, FirstName=claims.get('User.FirstName'),
            LastName=last, Alias='azjit', UserPermissionsSFContentUser=false, FederationIdentifier=oid, ProfileId=p.Id,
            TimeZoneSidKey='Asia/Kolkata', LocaleSidKey='en_US',
            EmailEncodingKey='UTF-8', LanguageLocaleKey='en_US');
    }

    global void updateUser(Id userId, Id provider, Id community, Id portal, String oid,
                           Map<String,String> claims, String assertion) {
        validate(provider,community,portal,oid,claims);
        require(userId != null && userId != existingUserId && oid != existingEntraObjectId, 'J08');
        User u = [SELECT IsActive, UserType, FederationIdentifier, Username FROM User WHERE Id = :userId];
        require(u.IsActive && u.UserType == 'Standard' && oid.equals(u.FederationIdentifier)
            && u.Username == login(claims), 'J09');
        // Repeat sign-ins never change access, profile, or contact details.
    }
}



