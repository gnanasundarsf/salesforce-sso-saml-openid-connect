global without sharing class GoogleOidcRegistrationHandler implements Auth.RegistrationHandler {
    private class AccessDeniedException extends Exception {}

    private static User resolve(Id portalId, Auth.UserData data, Boolean allowNew) {
        if (portalId != null || data == null || data.provider != 'Google' ||
            String.isBlank(data.identifier) || !Pattern.matches('[0-9]{1,100}', data.identifier) ||
            (data.attributeMap != null && data.attributeMap.containsKey('sfdc_networkid'))) {
            return null;
        }
        String key = 'google:' + data.identifier;
        String jitKey = 'google-jit:' + data.identifier;
        Set<String> keys = new Set<String>{key,jitKey};
        List<User> users = [
            SELECT Id, IsActive, UserType, FederationIdentifier, Username, Email
            FROM User WHERE FederationIdentifier IN :keys LIMIT 2
        ];
        if (!users.isEmpty()) {
            User u = users[0];
            if (users.size() != 1 || !u.IsActive || u.UserType != 'Standard'
                || !keys.contains(u.FederationIdentifier)) return null;
            if (jitKey.equals(u.FederationIdentifier)) {
                Contact source = approved(data);
                if (source == null || u.Email != data.email ||
                    u.Username != UserInfo.getOrganizationId() + '.' + source.Id + '@google-jit.invalid') return null;
            }
            return new User(Id = u.Id);
        }
        if (!allowNew) return null;
        Contact c = approved(data);
        if (c == null) return null;
        String login = UserInfo.getOrganizationId() + '.' + c.Id + '@google-jit.invalid';
        if ([SELECT count() FROM User WHERE Email = :c.Email OR Username = :login
             OR Username = :c.Email OR ContactId = :c.Id] > 0) return null;
        Profile p = [SELECT Id FROM Profile WHERE Name = 'Minimum Access - Salesforce' LIMIT 1];
        return new User(Username=login, FederationIdentifier=jitKey, FirstName=c.FirstName,
            LastName=c.LastName, Email=c.Email, Alias='gsso', ProfileId=p.Id, UserPermissionsSFContentUser=false,
            LocaleSidKey='en_US', LanguageLocaleKey='en_US', EmailEncodingKey='UTF-8',
            TimeZoneSidKey='Asia/Kolkata');
    }

    // Gmail is Google-hosted. Other domains require verified managed-domain claims.
    private static Contact approved(Auth.UserData data) {
        if (String.isBlank(data.email) || !data.email.toLowerCase().endsWith('@gmail.com') ||
            (data.attributeMap != null && data.attributeMap.containsKey('email_verified') &&
             data.attributeMap.get('email_verified') != 'true')) return null;
        List<Contact> rows = [SELECT Id, Email, FirstName, LastName, Allow_Google_SSO__c,
            SSO_User_Type__c FROM Contact WHERE Email = :data.email LIMIT 2];
        if (rows.size() != 1 || !rows[0].Allow_Google_SSO__c ||
            rows[0].SSO_User_Type__c != 'Internal') return null;
        return rows[0];
    }

    global User createUser(Id portalId, Auth.UserData data) {
        return resolve(portalId, data, true);
    }

    global void updateUser(Id userId, Id portalId, Auth.UserData data) {
        User matched = resolve(portalId, data, false);
        if (matched == null || matched.Id != userId) {
            throw new AccessDeniedException('Sign-in denied');
        }
    }
}



