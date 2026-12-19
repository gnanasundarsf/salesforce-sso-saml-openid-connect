@IsTest
private class EntraSamlJitHandlerTest {
    static final Id PROVIDER = UserInfo.getUserId();
    static final String OID = '11111111-2222-4333-8444-555555555555';
    static EntraSamlJitHandler h = new EntraSamlJitHandler();
    static Map<String,String> claims() {
        String key = 't' + UserInfo.getOrganizationId() + DateTime.now().getTime();
        return new Map<String,String>{'EntraObjectId'=>OID, 'User.FirstName'=>'Azure',
            'User.LastName'=>'Tester','User.Email'=>key+'@email.example.invalid',
            'User.Username'=>key+'@example.invalid',
            'User.ProfileId'=>UserInfo.getProfileId()};
    }
    static void reject(Id provider, Id community, Map<String,String> a) {
        try { h.createUser(provider,community,null,OID,a,null); }
        catch (Exception e) { Assert.isTrue(e.getMessage().startsWith('Entra sign-in denied J')); return; }
        Assert.fail('Expected denial');
    }
    private static void configure() {
        EntraSamlJitHandler.expectedProviderId = PROVIDER;
        EntraSamlJitHandler.allowedUpnDomain = '@example.invalid';
    }
    @IsTest static void firstAndRepeat() {
        configure();
        Map<String,String> a = claims();
        User u = h.createUser(PROVIDER,null,null,OID,a,null);
        Assert.isNull(u.Id);
        Assert.areEqual(OID,u.FederationIdentifier);
        Assert.areEqual([SELECT Id FROM Profile WHERE Name='Minimum Access - Salesforce' LIMIT 1].Id,u.ProfileId);
        Assert.areEqual(false,u.UserPermissionsSFContentUser);
        insert u;
        Assert.areEqual(false,[SELECT UserPermissionsSFContentUser FROM User WHERE Id=:u.Id].UserPermissionsSFContentUser);
        h.updateUser(u.Id,PROVIDER,null,null,OID,a,null);
        reject(PROVIDER,null,a);
        u.IsActive=false;
        update u;
        try { h.updateUser(u.Id,PROVIDER,null,null,OID,a,null); }
        catch (Exception e) { Assert.isTrue(e.getMessage().startsWith('Entra sign-in denied J')); return; }
        Assert.fail('Inactive user accepted');
    }
    @IsTest static void missingConfiguration() {
        reject(PROVIDER,null,claims());
    }
    @IsTest static void guards() {
        configure();
        reject(null,null,claims());
        reject(UserInfo.getProfileId(),null,claims());
        reject(PROVIDER,UserInfo.getUserId(),claims());
        for (String field : new List<String>{'User.Email','User.Username','User.LastName'}) {
            Map<String,String> a = claims();
            a.remove(field);
            reject(PROVIDER,null,a);
        }
        Map<String,String> bad = claims();
        bad.remove('EntraObjectId');
        Assert.areEqual(OID,h.createUser(PROVIDER,null,null,OID,bad,null).FederationIdentifier);
        bad.put('EntraObjectId','wrong');
        reject(PROVIDER,null,bad);
        bad = claims();
        bad.put('User.Email',UserInfo.getUserEmail());
        reject(PROVIDER,null,bad);
        bad = claims();
        bad.put('User.Username','other@unapproved.example.invalid');
        reject(PROVIDER,null,bad);
    }
    @IsTest static void ownerLink() {
        configure();
        String ownerOid = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
        EntraSamlJitHandler.existingUserId = UserInfo.getUserId();
        EntraSamlJitHandler.existingEntraObjectId = ownerOid;
        EntraSamlJitHandler.existingSalesforceUsername = UserInfo.getUserName();
        User result = h.createUser(PROVIDER,null,null,ownerOid,
            new Map<String,String>{'EntraObjectId'=>ownerOid},null);
        Assert.areEqual(UserInfo.getUserId(),result.Id);
        Assert.areEqual(1,result.getPopulatedFieldsAsMap().size());
        try { h.updateUser(result.Id,PROVIDER,null,null,OID,claims(),null); }
        catch (Exception e) { Assert.isTrue(e.getMessage().startsWith('Entra sign-in denied J')); return; }
        Assert.fail('Owner relinking allowed');
    }
}



