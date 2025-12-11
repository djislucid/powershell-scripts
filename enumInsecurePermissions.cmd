wmic service WHERE "NOT PathName LIKE '%system32%' AND NOT PathName LIKE '%c:\\windows\\%' AND Status='OK' AND StartMode='Auto'" get DisplayName,Name,PathName,StartName,State | findstr /i /v """

