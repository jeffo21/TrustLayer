export function calculateScore(data){

    let score = 100;

    if(!data.https)
        score-=20;

    if(!data.dns)
        score-=30;

    if(data.brand)
        score-=40;

    return Math.max(score,0);

}