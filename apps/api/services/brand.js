const brands = [
    "amazon",
    "paypal",
    "apple",
    "microsoft",
    "google",
    "facebook",
    "netflix",
    "bankofamerica"
];

export function detectBrand(hostname){

    const lower = hostname.toLowerCase();

    for(const brand of brands){

        if(lower.includes(brand.replace("o","0"))){
            return {
                suspicious:true,
                brand
            };
        }

    }

    return {
        suspicious:false
    };

}