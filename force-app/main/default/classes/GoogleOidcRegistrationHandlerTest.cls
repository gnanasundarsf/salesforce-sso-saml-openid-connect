@IsTest
private class GoogleOidcRegistrationHandlerTest {
    private static Auth.UserData gmail() {
        return new Auth.UserData('456789123','Test','Pilot','Test Pilot','labjit456789123@gmail.com',
            null,'pilot','en_US','Google',null,new Map<String,String>{'email_verified'=>'true'});
    }

    @IsTest static void contactGate() {
        GoogleOidcRegistrationHandler h = new GoogleOidcRegistrationHandler();
        Auth.UserData d = gmail();
        Contact c = new Contact(LastName='Pilot',Email=d.email,SSO_User_Type__c='Internal');
        insert c;
        Assert.isNull(h.createUser(null,d));
        c.Allow_Google_SSO__c = true;
        c.SSO_User_Type__c = 'Partner';
        update c;
        Assert.isNull(h.createUser(null,d));
        c.SSO_User_Type__c = 'Internal';
        update c;
        c.Email = 'other@example.invalid';
        Assert.isFalse(Database.update(c,false).isSuccess());
        insert new Contact(LastName='Duplicate',Email=d.email);
        Assert.isNull(h.createUser(null,d));
    }

    @IsTest static void provisionAndRevoke() {
        GoogleOidcRegistrationHandler h = new GoogleOidcRegistrationHandler();
        Auth.UserData d = gmail();
        Contact c = new Contact(LastName='Pilot',Email=d.email,SSO_User_Type__c='Internal',
            Allow_Google_SSO__c=true);
        insert c;
        User u = h.createUser(null,d);
        Assert.isNotNull(u);
        Assert.isNull(u.ContactId);
        Assert.areEqual('google-jit:456789123',u.FederationIdentifier);
        System.runAs(new User(Id=UserInfo.getUserId())) { insert u; }
        h.updateUser(u.Id,null,d);
        Assert.areEqual(u.Id,h.createUser(null,d).Id);
        c.Allow_Google_SSO__c=false;
        update c;
        Assert.isNull(h.createUser(null,d));
    }
    private static Auth.UserData identity(String subject, String provider) {
        return new Auth.UserData(subject,'Test','Pilot','Test Pilot',UserInfo.getUserEmail(),
            null,'pilot','en_US',provider,null,new Map<String,String>());
    }

    @IsTest static void authorizedAndRevoked() {
        User u = new User(Username='pilot'+UserInfo.getOrganizationId()+DateTime.now().getTime()+'@example.invalid',
            Email='sf-pilot@example.invalid', FederationIdentifier='google:123456789',
            LastName='Pilot', Alias='testuser', ProfileId=UserInfo.getProfileId(),
            TimeZoneSidKey='Asia/Kolkata',LocaleSidKey='en_US',LanguageLocaleKey='en_US',
            EmailEncodingKey='UTF-8');
        insert u;
        GoogleOidcRegistrationHandler h = new GoogleOidcRegistrationHandler();
        Auth.UserData d = identity('123456789','Google');
        Integer before = Limits.getDmlStatements();
        Assert.areEqual(u.Id,h.createUser(null,d).Id);
        h.updateUser(u.Id,null,d);
        Assert.areEqual(before,Limits.getDmlStatements());
        Boolean denied = false;
        try { h.updateUser(UserInfo.getUserId(),null,d); }
        catch (Exception e) { denied = e.getMessage() == 'Sign-in denied'; }
        Assert.isTrue(denied);
        u.IsActive=false;
        update u;
        Assert.isNull(h.createUser(null,d));
        denied=false;
        try { h.updateUser(u.Id,null,d); }
        catch (Exception e) { denied = e.getMessage() == 'Sign-in denied'; }
        Assert.isTrue(denied);
    }

    @IsTest static void rejectUnknownAndWrongContext() {
        GoogleOidcRegistrationHandler h = new GoogleOidcRegistrationHandler();
        Assert.isNull(h.createUser(null,null));
        Assert.isNull(h.createUser(null,identity('123','Other')));
        Assert.isNull(h.createUser(null,identity('invalid','Google')));
        Assert.isNull(h.createUser(null,identity('998877665544332211','Google')));
        Assert.isNull(h.createUser(UserInfo.getUserId(),identity('123','Google')));
        Assert.areEqual(0,Limits.getDmlStatements());
    }
}

